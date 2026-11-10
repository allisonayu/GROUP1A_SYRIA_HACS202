#!/bin/bash
# starts all data collection at the beginning of a cycle:
# - saves info about each honeypot in info.txt
# - starts MITM process per honeypot (records logins/keystrokes/commands)
# - starts tcpdump (network traffic) and resource monitor (CPU/mem)

# load settings from config.sh
set -euo pipefail

source "$(dirname "$0")/../config.sh"
CURR_DIR="$(cd -- "$(dirname "$0")" && pwd)"

mkdir -p "$STATE_DIR"
exec 9>"$STATE_DIR/cycle.lock"
flock -n 9 || { echo "another cycle operation is running" >&2; exit 1; }
[ ! -e "$STATE_DIR/reset-in-progress" ] || { echo "finish the reset before recording" >&2; exit 1; }
[ -f "$ASSIGNMENTS_FILE" ] || { echo "no saved PII assignments; reset first" >&2; exit 1; }

# make data folder; start cycle counter at 1 if doesn't exist
mkdir -p $DATA_DIR
if [ ! -f $CYCLE_FILE ]; then
    echo 1 > $CYCLE_FILE
fi
CYCLE=$(cat "$CYCLE_FILE")
[[ "$CYCLE" =~ ^[1-9][0-9]*$ ]] || exit 1
[ "$(wc -l < "$ASSIGNMENTS_FILE")" -eq 4 ] || exit 1
[ "$(cut -f1 "$ASSIGNMENTS_FILE" | sort -u | wc -l)" -eq 4 ] || exit 1
[ "$(cut -f2 "$ASSIGNMENTS_FILE" | sort -u | wc -l)" -eq 4 ] || exit 1
for NAME in "${CONTAINERS[@]}"; do
    IFS=$'\t' read -r SAVED_NAME LEVEL EXPECTED SAVED_CYCLE < <(awk -F '\t' -v name="$NAME" '$1 == name' "$ASSIGNMENTS_FILE")
    [ "$SAVED_NAME" = "$NAME" ] && [ "$SAVED_CYCLE" = "$CYCLE" ] || exit 1
    [[ "$EXPECTED" =~ ^[0-9]+$ ]] || exit 1
    VALID=0
    for j in "${!PII_LEVELS[@]}"; do
        if [ "$LEVEL" = "${PII_LEVELS[$j]}" ] && [ "$EXPECTED" -ge "${TICKET_MINS[$j]}" ] && [ "$EXPECTED" -le "${TICKET_MAXS[$j]}" ]; then VALID=1; break; fi
    done
    [ "$VALID" -eq 1 ] || { echo "$NAME has an invalid PII assignment" >&2; exit 1; }
    lxc exec "$NAME" -- systemctl is-active --quiet ssh || exit 1
    ACTUAL=$(lxc exec "$NAME" -- find "$TICKETS_DIR" -maxdepth 1 -type f -name "*.json" -printf "." | wc -c)
    [ "$ACTUAL" -eq "$EXPECTED" ] || { echo "$NAME ticket count does not match the saved assignment" >&2; exit 1; }
    if screen -ls 2>/dev/null | grep -q "\.mitm_${NAME}[[:space:]]"; then
        echo "$NAME MITM is already running; export first" >&2
        exit 1
    fi
done
if [ -d "$DATA_DIR/cycle_$CYCLE" ]; then
    echo "cycle $CYCLE already has data; check it before recording again" >&2
    exit 1
fi

# if this cycle already has pids file, collectors already running
if [ -f "$DATA_DIR/cycle_$CYCLE/pids.txt" ]; then
  echo "collectors already for cycle $CYCLE. Run export_logs.sh first"
  exit 1
fi

mkdir -p "$DATA_DIR/cycle_$CYCLE"
cat /proc/sys/kernel/random/boot_id > "$DATA_DIR/cycle_$CYCLE/boot_id"

iptables -w 10 -C INPUT -p tcp --dport 10001:10004 -m comment --comment hp-startup-gate -j DROP 2>/dev/null || iptables -w 10 -I INPUT 1 -p tcp --dport 10001:10004 -m comment --comment hp-startup-gate -j DROP

# repeat for each honeypot
for i in "${!CONTAINERS[@]}"; do
    NAME=${CONTAINERS[$i]}
    OUT=$DATA_DIR/cycle_$CYCLE/$NAME
    mkdir -p $OUT
    mkdir -p "/root/MITM_data/$NAME"

    # skip this honeypot if container isn't running
    STATE=$(lxc list "$NAME" -c s --format csv)
    if [ "$STATE" != "RUNNING" ]; then
      echo "WARNING: $NAME isn't running, stop" >&2
      exit 1
    fi

    # info about this cycle
    IFS=$'\t' read -r SAVED_NAME LEVEL TICKETS SAVED_CYCLE < <(awk -F '\t' -v name="$NAME" '$1 == name' "$ASSIGNMENTS_FILE")
    {
      echo "container: $NAME"
      echo "pii level: $LEVEL"
      echo "tickets: $TICKETS"
      echo "cycle: $CYCLE"
      echo "idle timeout: ${HACS_IDLE_TIMEOUT:-$IDLE_TIMEOUT}"
      echo "session timeout: ${HACS_SESSION_TIMEOUT:-$SESSION_TIMEOUT}"
      echo "deployment: $(cat "$STATE_DIR/deployment-mode" 2>/dev/null || echo private-validation)"
      echo "start: $(date -u '+%F %T') UTC"
    } > "$OUT/info.txt"

    mkdir -p "$OUT/honey"
    lxc file pull --quiet -r "$NAME$TICKETS_DIR" "$OUT/honey/"
    (cd "$OUT/honey" && find . -type f -name '*.json' -print0 | sort -z | xargs -0 -r sha256sum) > "$OUT/honey.sha256"

    # copy this honeypot's config to where mitm reads it
    cp "$CURR_DIR/../mitm/config_$NAME.js" /root/honeypots/MITM/config/

    # start mitm in background "screen" if not running
    # output saved in mitm.log
    if screen -ls | grep -q "\.mitm_$NAME"; then
      echo "MITM for $NAME already running"
    else
      screen -dmS "mitm_$NAME" bash -c "node /root/honeypots/MITM/mitm/index.js config_$NAME.js 2>&1 | tee -a /root/MITM_data/$NAME/mitm.log" 9>&-
      echo "started MITM for $NAME"
    fi

    READY=0
    for _ in $(seq 10); do
        if ss -lntH "sport = :$((10001 + i))" | grep -q .; then READY=1; break; fi
        sleep 1
    done
    [ "$READY" -eq 1 ] || { echo "MITM did not start for $NAME" >&2; exit 1; }

    "$PYTHON" "$SCRIPTS_DIR/lifecycle.py" start-extra "$NAME" "$OUT"

    # record network traffic
    tcpdump -i lxdbr0 host "${CONTAINER_IPS[$i]}" -w "$OUT/network.pcap" > "$OUT/tcpdump.err" 2>&1 9>&- &
    TPID=$!
    echo $TPID >> "$DATA_DIR/cycle_$CYCLE/pids.txt"
    printf '%s %s\n' "$TPID" "$(awk '{print $22}' "/proc/$TPID/stat")" >> "$DATA_DIR/cycle_$CYCLE/pids.tsv"
    sleep 1 # so tcpdump has time to fail
    kill -0 "$TPID" 2>/dev/null || { echo "tcpdump failed for $NAME (see $OUT/tcpdump.err)" >&2; exit 1; }

    # record cpu and memory
    "$CURR_DIR/resource_monitor.sh" "$NAME" "$OUT" 9>&- &
    RPID=$!
    echo "$RPID" >> "$DATA_DIR/cycle_$CYCLE/pids.txt"
    printf '%s %s\n' "$RPID" "$(awk '{print $22}' "/proc/$RPID/stat")" >> "$DATA_DIR/cycle_$CYCLE/pids.tsv"

    echo "recording $NAME ($LEVEL, $TICKETS tickets)"
done

iptables -w 10 -D INPUT -p tcp --dport 10001:10004 -m comment --comment hp-startup-gate -j DROP

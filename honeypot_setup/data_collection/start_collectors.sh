#!/bin/bash
# starts all data collection at the beginning of a cycle:
# - saves info about each honeypot in info.txt
# - starts MITM process per honeypot (records logins/keystrokes/commands)
# - starts tcpdump (network traffic) and resource monitor (CPU/mem)

# load settings from config.sh
source "$(dirname "$0")/../config.sh"
CURR_DIR="$(dirname "$0")"

# make data folder; start cycle counter at 1 if doesn't exist
mkdir -p $DATA_DIR
if [ ! -f $CYCLE_FILE ]; then
    echo 1 > $CYCLE_FILE
fi
CYCLE=$(cat $CYCLE_FILE)

# if this cycle already has pids file, collectors already running
if [ -f "$DATA_DIR/cycle_$CYCLE/pids.txt" ]; then
  echo "collectors already for cycle $CYCLE. Run export_logs.sh first"
  exit 1
fi

# repeat for each honeypot
for i in "${!CONTAINERS[@]}"; do
    NAME=${CONTAINERS[$i]}
    OUT=$DATA_DIR/cycle_$CYCLE/$NAME
    mkdir -p $OUT
    mkdir -p "/root/MITM_data/$NAME"

    # skip this honeypot if container isn't running
    STATE=$(lxc list "$NAME" -c s --format csv)
    if [ "$STATE" != "RUNNING" ]; then
      echo "WARNING: $NAME isn't running, skip"
      continue
    fi

    # info about this cycle
    TICKETS=$(lxc exec $NAME -- ls "$TICKETS_DIR" | wc -l)
    {
      echo "container: $NAME"
      echo "pii level: ${PII_LEVELS[$i]}"
      echo "tickets: $TICKETS"
      echo "cycle: $CYCLE"
      echo "start: $(date -u '+%F %T') UTC"
    } > "$OUT/info.txt"

    # copy this honeypot's config to where mitm reads it
    cp "$CURR_DIR/../mitm/config_$NAME.js" /root/honeypots/MITM/config/

    # start mitm in background "screen" if not running
    # output saved in mitm.log
    if screen -ls | grep -q "\.mitm_$NAME"; then
      echo "MITM for $NAME already running"
    else
      screen -dmS "mitm_$NAME" bash -c "node /root/honeypots/MITM/mitm/index.js config_$NAME.js 2>&1 | tee -a /root/MITM_data/$NAME/mitm.log"
      echo "started MITM for $NAME"
    fi

    # record network traffic
    tcpdump -i lxdbr0 host "${CONTAINER_IPS[$i]}" -w "$OUT/network.pcap" > "$OUT/tcpdump.err" 2>&1 &
    TPID=$!
    echo $TPID >> "$DATA_DIR/cycle_$CYCLE/pids.txt"
    sleep 1 # so tcpdump has time to fail
    kill -0 $TPID 2>/dev/null || echo "WARNING: tcpdump failed for $NAME (see $OUT/tcpdump.err)"

    # record cpu and memory
    "$CURR_DIR/resource_monitor.sh" "$NAME" "$OUT" &
    echo $! >> "$DATA_DIR/cycle_$CYCLE/pids.txt"

    echo "recording $NAME"
done

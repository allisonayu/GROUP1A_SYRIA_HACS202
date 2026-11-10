#!/bin/bash
# starts recording data at the start of each cycle
# run with: sudo ./start_collectors.sh

source "$(dirname "$0")/../config.sh"

mkdir -p $DATA_DIR
if [ ! -f $CYCLE_FILE ]; then
    echo 1 > $CYCLE_FILE
fi
CYCLE=$(cat $CYCLE_FILE)

for i in "$(!CONTAINERS[@])"; do
    NAME=${CONTAINERS[$i]}
    OUT=$DATA_DIR/cycle_$CYCLE/$NAME
    mkdir -p $OUT

    # info about this cycle
    TICKETS=$(lxc exec $NAME -- ls $TICKETS_DIR | wc -l)
    echo "container: $NAME" > $OUT/info.txt
    echo "pii level: ${PII_LEVELS[$i]}" >> $OUT/info.txt
    echo "tickets: $TICKETS" >> $OUT/info.txt
    echo "cycle: $CYCLE" >> $OUT/info.txt
    echo "start: $(date)" >> $OUT/info.txt

    # record network traffic
    tcpdump -i lxdbr0 host ${CONTAINER_IPS[$i]} -w $OUT/network.pcap > /dev/null 2>&1 &
    echo $! >> $DATA_DIR/cycle_$CYCLE/pids.txt

    # record cpu and memory
    $(dirname "$0")/resource_monitor.sh $NAME $OUT &
    echo $! >> $DATA_DIR/cycle_$CYCLE/pids.txt

    echo "recording $NAME"
done

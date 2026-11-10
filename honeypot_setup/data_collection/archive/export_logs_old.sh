#!/bin/bash
# run at the end of each cycle BEFORE the reset
# stops recording, zips the data, and moves to the next cycle
# run with: sudo ./export_logs.sh

source "$(dirname "$0")/../config.sh"

CYCLE=$(cat $CYCLE_FILE)

# stop tcpdump and resource monitors
for PID in $(cat $DATA_DIR/cycle_$CYCLE/pids.txt); do
    kill $PID
done
rm $DATA_DIR/cycle_$CYCLE/pids.txt

# one last copy of the logs
$(dirname "$0")/copy_logs2.sh

# zip it
mkdir -p $EXPORT_DIR
tar -czf $EXPORT_DIR/cycle_$CYCLE.tar.gz -C $DATA_DIR cycle_$CYCLE
echo "saved $EXPORT_DIR/cycle_$CYCLE.tar.gz"

# next cycle
echo $((CYCLE + 1)) > $CYCLE_FILE

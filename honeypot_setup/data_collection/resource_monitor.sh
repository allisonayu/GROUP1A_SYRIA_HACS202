#!/bin/bash
# saves cpu and memory for one container every minute

source "$(dirname "$0")/../config.sh"

NAME=$1
OUT=$2

echo "time,state,cpu,memory" > $OUT/resources.csv

while true; do
    STATE=$(lxc list $NAME -c s --format csv)
    CPU=$(lxc info $NAME | grep "CPU usage (in seconds)" | awk -F: '{print $2}')
    MEM=$(lxc info $NAME | grep "Memory (current)" | awk -F: '{print $2}')
    echo "$(date '+%F %T'),$STATE,$CPU,$MEM" >> $OUT/resources.csv
    sleep 60
done

#!/bin/bash
# saves cpu and memory for one container every minute

set -euo pipefail

source "$(dirname "$0")/../config.sh"

NAME=$1
OUT=$2

echo "time,state,cpu_seconds,memory_bytes" > "$OUT/resources.csv"

while true; do
    SAMPLE=$(lxc query "/1.0/instances/$NAME/state" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(str(s["status"])+","+str(s["cpu"]["usage"]/1e9)+","+str(s["memory"]["usage"]))')
    echo "$(date -u '+%FT%TZ'),$SAMPLE" >> "$OUT/resources.csv"
    sleep 60
done

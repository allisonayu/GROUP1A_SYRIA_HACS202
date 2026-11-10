#!/bin/bash
LOGDIR=/var/log/sessions # folder inside honeypot container where logs will be saved
IP=${SSH_CLIENT%% *} # keep attacker IP address
# unique name for this session's files (date+time, IP, process ID)
NAME="$LOGDIR/$(date -u +%Y%m%dT%H%M%SZ)_${IP}_$$"

# save info about this session in meta file
# ex: 20261102T213200Z_1.2.3.4_111
#     ^date    ^time   ^IP     ^ process ID 
echo "start=$(date -u '+%F %T') UTC" > "$NAME.meta"
echo "ip=$IP" >> "$NAME.meta"
echo "command=${SSH_ORIGINAL_COMMAND:-none}" >> "$NAME.meta" # SSH_OG_CMD is command attacker asked to run

# if attacker on real interactive terminal
if [ -t 0 ]; then
  # record session with script tool
  # -q: don't print start/stop msgs
  # -f: save to file when this happens so nothing is lost if connection drops
  # -T: timing file (replay session at OG speed)
  # -I: save everything they type
  # -O: save everything shown on their screen
  # -c: cmd to run
  exec script -q -f -T "$NAME.time" -I "$NAME.in" -O "$NAME.out" -c "${SSH_ORIGINAL_COMMAND:-bash -l}"
else
  exec /bin/bash -c "${SSH_ORIGINAL_COMMAND:-true}" # not interactive; run their cmd
fi

#!/bin/bash
# resets a honeypot by rolling it back to its clean snapshot
# usage: ./reset_honeypot.sh workstation1 (or --all)
# needs a snapshot called "clean" on each one first: lxc snapshot workstation1 clean

HONEYPOTS="workstation1 workstation2 workstation3 workstation4"
SNAPSHOT="clean"
DIR="$HOME/scripts"
LOG="$DIR/reset.log"
STATE="$DIR/state"

mkdir -p "$STATE"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOG"
}

reset() {
    name=$1

    # dont touch anything thats not a honeypot
    if [[ " $HONEYPOTS " != *" $name "* ]]; then
        log "$name isn't one of our honeypots, skipping"
        return
    fi

    # isaacs script makes this file after saving logs
    if [ ! -f "$STATE/$name.exported" ]; then
        log "$name logs not exported yet, skipping"
        return
    fi

    if ! lxc config show "$name/$SNAPSHOT" >/dev/null 2>&1; then
        log "$name has no '$SNAPSHOT' snapshot, skipping"
        return
    fi

    log "resetting $name"
    if ! lxc restore "$name" "$SNAPSHOT"; then
        log "restore failed for $name"
        return
    fi
    lxc start "$name" 2>/dev/null

    # wait for it to come back with an ip
    for _ in $(seq 30); do
        ip=$(lxc list "$name" -c 4 --format csv | cut -d' ' -f1)
        [ -n "$ip" ] && break
        sleep 2
    done
    if [ -z "$ip" ]; then
        log "$name didn't get an ip, check it manually"
        return
    fi

    # save ip for port forwarding
    echo "$ip" > "$STATE/$name.ip"
    rm -f "$STATE/$name.exported"
    log "$name is back up at $ip"
}

if [ $# -eq 0 ]; then
    echo "usage: $0 <container> or --all"
    exit 1
fi

if [ "$1" == "--all" ]; then
    for hp in $HONEYPOTS; do reset "$hp"; done
else
    for hp in "$@"; do reset "$hp"; done
fi

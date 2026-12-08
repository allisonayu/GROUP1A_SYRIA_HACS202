#!/bin/bash
# resets a honeypot by rolling it back to its clean snapshot
# usage: ./reset_honeypot.sh --all
# needs a snapshot called "prepared" on each one first: lxc snapshot workstation1 prepared

set -euo pipefail

SCRIPTS="$(cd -- "$(dirname "$0")" && pwd)"
source "$SCRIPTS/honeypot_setup/config.sh"
HONEYPOTS="${CONTAINERS[*]}"
SNAPSHOT="$SNAPSHOT_NAME"
DIR="$SCRIPTS"
LOG="$DIR/reset.log"
STATE="$STATE_DIR"
GENERATOR="$DIR/ticket_generator.py"

mkdir -p "$STATE"
exec 9>"$STATE/cycle.lock"
flock -n 9 || { echo "another cycle operation is running" >&2; exit 1; }

PYTHON_RUN=("$PYTHON")
if [ "$(id -u)" -eq 0 ]; then
    PYTHON_RUN=(runuser -u aces -- "$PYTHON")
fi
"${PYTHON_RUN[@]}" -c 'import faker' || exit 1
CYCLE=$(cat "$CYCLE_FILE")
[[ "$CYCLE" =~ ^[1-9][0-9]*$ ]] || { echo "invalid cycle number" >&2; exit 1; }

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" | tee -a "$LOG"
}

reset() {
    local name=$1 level=$2 count=$3 PASS=$4 ip=""
    local tmp="$TICKET_TMP/$name" actual

    # dont touch anything thats not a honeypot
    if [[ " $HONEYPOTS " != *" $name "* ]]; then
        log "$name isn't one of our honeypots, skipping"
        return 1
    fi

    # isaacs script makes this file after saving logs
    if [ "$INITIALIZE" -eq 0 ] && [ ! -f "$STATE/$name.exported" ]; then
        log "$name logs not exported yet, skipping"
        return 1
    fi

    if ! lxc config show "$name/$SNAPSHOT" >/dev/null 2>&1; then
        log "$name has no '$SNAPSHOT' snapshot, skipping"
        return 1
    fi

    log "resetting $name"
    if [ "$(lxc list "^${name}$" -c s --format csv)" = "RUNNING" ]; then
        lxc stop "$name"
    fi
    if ! lxc restore "$name" "$SNAPSHOT"; then
        log "restore failed for $name"
        return 1
    fi
    lxc start "$name"

    # wait for it to come back with an ip
    for _ in $(seq 90); do
        ip=$(lxc list "^${name}$" -c 4 --format csv | cut -d' ' -f1)
        if [ -n "$ip" ] && lxc exec "$name" -- systemctl is-active --quiet ssh; then break; fi
        ip=""
        sleep 2
    done
    if [ -z "$ip" ]; then
        log "$name didn't get an ip, check it manually"
        return 1
    fi

    # Preserve the decoy's non-sudo primary group and home.
    lxc exec "$name" -- usermod --login admin "$USERNAME"
    printf '%s:%s\n' admin "$PASS" root "$ROOT_DECOY_PASSWORD" | lxc exec "$name" -T -- chpasswd -c SHA512
    printf "%s\n" "PermitRootLogin yes" | lxc exec "$name" -T -- tee /etc/ssh/sshd_config.d/00-decoy-root.conf >/dev/null
    lxc exec "$name" -- sshd -t
    lxc exec "$name" -- systemctl reload ssh
    lxc exec "$name" -- rm -f /etc/profile.d/cmdlog.sh
    lxc exec "$name" -- chmod 600 /var/log/commands.log
    lxc exec "$name" -- hostnamectl set-hostname hrdesk
    lxc exec "$name" -- sed -i "s/\b$name\b/hrdesk/g" /etc/hosts
    lxc exec "$name" -- mkdir -p "$TICKETS_DIR"
    # clear old tickets before loading this cycle's amount
    lxc exec "$name" -- find "$TICKETS_DIR" -mindepth 1 -maxdepth 1 -delete
    if [ "$count" -gt 0 ]; then
        lxc file push --quiet "$tmp"/*.json "$name$TICKETS_DIR/"
    fi
    lxc exec "$name" -- chown -R "admin:$USERNAME" "$TICKETS_DIR"
    actual=$(lxc exec "$name" -- find "$TICKETS_DIR" -maxdepth 1 -type f -name "*.json" -printf "." | wc -c)
    [ "$actual" -eq "$count" ] || { log "$name ticket count mismatch"; return 1; }
    log "$name loaded $count $level tickets"

    # save ip for port forwarding
    echo "$ip" > "$STATE/$name.ip"
    log "$name is back up at $ip"
}

INITIALIZE=0
if [ "$#" -eq 1 ] && [ "$1" = "--initialize" ]; then
    [ ! -e "$ASSIGNMENTS_FILE" ] || { echo "assignments already exist" >&2; exit 1; }
    "$PYTHON" "$DIR/lifecycle.py" verify-initial-backup
    INITIALIZE=1
    set -- --all
fi

if [ "$#" -ne 1 ] || [ "$1" != "--all" ]; then
    echo "usage: $0 --all (resets all four so there is one of each PII level)"
    exit 1
fi

[ "${#CONTAINERS[@]}" -eq 4 ] && [ "${#PII_LEVELS[@]}" -eq 4 ] && [ "${#TICKET_MINS[@]}" -eq 4 ] && [ "${#TICKET_MAXS[@]}" -eq 4 ] || exit 1
for name in "${CONTAINERS[@]}"; do
    lxc info "$name" >/dev/null 2>&1 || { log "$name doesn't exist"; exit 1; }
    lxc config show "$name/$SNAPSHOT" >/dev/null 2>&1 || { log "$name has no clean snapshot"; exit 1; }
    if [ "$INITIALIZE" -eq 0 ]; then
    [ -f "$STATE/$name.exported" ] && [ "$(cat "$STATE/$name.exported")" = "$((CYCLE - 1))" ] || {
        log "$name needs a successful export for the previous cycle"
        exit 1
    }
    fi
    if screen -ls 2>/dev/null | grep -q "\.mitm_${name}[[:space:]]"; then
        log "$name MITM is still running, export first"
        exit 1
    fi
done

if [ "$(id -u)" -eq 0 ]; then
    TICKET_TMP=$(runuser -u aces -- mktemp -d)
else
    TICKET_TMP=$(mktemp -d)
fi
trap 'rm -rf -- "$TICKET_TMP"' EXIT
STAGED="$TICKET_TMP/assignments.tsv"
mapfile -t LEVEL_ORDER < <(printf '%s\n' "${!PII_LEVELS[@]}" | shuf)
for i in "${!CONTAINERS[@]}"; do
    name=${CONTAINERS[$i]}
    j=${LEVEL_ORDER[$i]}
    level=${PII_LEVELS[$j]}
    count=$(shuf -i "${TICKET_MINS[$j]}-${TICKET_MAXS[$j]}" -n 1)
    printf '%s\t%s\t%s\t%s\n' "$name" "$level" "$count" "$CYCLE" >> "$STAGED"
    if [ "$count" -gt 0 ]; then
        "${PYTHON_RUN[@]}" "$GENERATOR" --level "$level" --count "$count" --out-dir "$TICKET_TMP/$name"
    fi
done

IFS= read -r ROOT_DECOY_PASSWORD < "$DECOY_PASSWORD_FILE"
[ -n "$ROOT_DECOY_PASSWORD" ] || exit 1
IFS= read -r DECOY_PASSWORD < /etc/honeypot-admin-password
[ -n "$DECOY_PASSWORD" ] || exit 1
PASSWORD_ORDER=()
for _decoy in "${CONTAINERS[@]}"; do PASSWORD_ORDER+=("$DECOY_PASSWORD"); done
unset _decoy DECOY_PASSWORD
i=0
printf '%s\n' "$CYCLE" > "$STATE/reset-in-progress"
while IFS=$'\t' read -r name level count cycle; do
    reset "$name" "$level" "$count" "${PASSWORD_ORDER[$i]}" </dev/null
    i=$((i + 1))
done < "$STAGED"
install -m 644 "$STAGED" "$ASSIGNMENTS_FILE.tmp"
mv "$ASSIGNMENTS_FILE.tmp" "$ASSIGNMENTS_FILE"
for name in "${CONTAINERS[@]}"; do
    rm -f "$STATE/$name.exported"
done
rm -f "$STATE/reset-in-progress"
log "all four ready for cycle $CYCLE"

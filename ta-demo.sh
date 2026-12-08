#!/usr/bin/env bash
set -euo pipefail

scripts=/home/aces/scripts
data=/var/honeypot_data
exports=/var/honeypot_exports

usage() {
    echo "Usage: bash ta-demo.sh status | count WORKSTATION | wait OLD_CYCLE | evidence CYCLE WORKSTATION"
}

case "${1:-}" in
    status)
        sudo systemctl is-active honeypot-lifecycle
        sudo cat "$scripts/state/assignments.tsv"
        ;;
    count)
        ws=${2:-}
        [[ $ws =~ ^workstation[1-4]$ ]] || { usage; exit 2; }
        sudo awk -v ws="$ws" '$1 == ws {print "Assignment:", $0}' "$scripts/state/assignments.tsv"
        printf 'Actual ticket count: '
        sudo lxc exec "$ws" -- sh -ec 'cd /home/helpdesk/tickets; find . -maxdepth 1 -type f -name "*.json" | wc -l'
        ;;
    wait)
        old=${2:-}
        [[ $old =~ ^[0-9]+$ ]] || { usage; exit 2; }
        sudo -v
        for ((i=0; i<180; i++)); do
            cycle=$(sudo cat "$data/cycle.txt")
            if [[ $cycle != "$old" ]] && sudo test -f "$data/cycle_$cycle/collectors-ready"; then
                printf 'Cycle %s is ready.\n' "$cycle"
                sudo cat "$scripts/state/assignments.tsv"
                exit 0
            fi
            sleep 2
        done
        echo "Still waiting after six minutes. Check: sudo journalctl -u honeypot-lifecycle -n 30"
        exit 1
        ;;
    evidence)
        cycle=${2:-}
        ws=${3:-}
        [[ $cycle =~ ^[0-9]+$ && $ws =~ ^workstation[1-4]$ ]] || { usage; exit 2; }
        base=cycle_$cycle
        archive=$exports/$base.tar.gz
        sudo tar -tzf "$archive" | awk -v prefix="$base/$ws/mitm/" 'index($0, prefix) == 1'
        sudo tar -xOf "$archive" "$base/assignments.tsv" "$base/$ws/leave_reason"
        printf 'MITM log command:\n'
        printf 'sudo tar -xOf %q %q | less\n' "$archive" "$base/$ws/mitm/mitm.log"
        ;;
    *)
        usage
        exit 2
        ;;
esac

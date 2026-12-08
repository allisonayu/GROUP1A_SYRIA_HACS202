#!/bin/bash
# verify_data_collection.sh
# Checks that our data collection is working for every honeypot.
#
# How to use (run as root on lxc-host):
#   sudo ./verify_data_collection.sh live          -> run WHILE a cycle is running
#   sudo ./verify_data_collection.sh after <N>     -> run AFTER export_logs.sh finished cycle N
#
# Prints PASS / FAIL / WARN for each check and a total at the end.

MODE=$1
CYCLE=$2

# ---------- settings (loads config.sh if we can find it) ----------
CONTAINERS=("workstation1" "workstation2" "workstation3" "workstation4")
DATA_DIR="/var/honeypot_data"
EXPORT_DIR="/var/honeypot_exports"
CYCLE_FILE="/var/honeypot_data/cycle.txt"
ASSIGNMENTS_FILE="/home/aces/scripts/state/assignments.tsv"
MITM_DATA="/root/MITM_data"
FIRST_PORT=10001
# set this to the ticket folder inside the containers if you want the
# "ticket count matches info.txt" check, e.g. TICKET_DIR="/home/helpdesk/tickets"
TICKET_DIR=""

SCRIPT_DIR=$(dirname "$0")
for c in "$SCRIPT_DIR/config.sh" "$SCRIPT_DIR/data_collection/config.sh" "$HOME/scripts/honeypot_setup/config.sh"; do
    if [ -f "$c" ]; then
        echo "Loading settings from $c"
        source "$c"
        break
    fi
done

# config.sh calls it TICKETS_DIR
if [ -z "$TICKET_DIR" ] && [ -n "$TICKETS_DIR" ]; then
    TICKET_DIR="$TICKETS_DIR"
fi

PASSED=0
FAILED=0
WARNED=0

pass() { echo "  [PASS] $1"; PASSED=$((PASSED + 1)); }
fail() { echo "  [FAIL] $1"; FAILED=$((FAILED + 1)); }
warn() { echo "  [WARN] $1"; WARNED=$((WARNED + 1)); }

# ---------- checks while a cycle is running ----------
live_checks() {
    port=$FIRST_PORT
    for name in "${CONTAINERS[@]}"; do
        echo ""
        echo "== $name (MITM port $port) =="

        # container running?
        if lxc list "$name" -c s --format csv 2>/dev/null | grep -q RUNNING; then
            pass "container is running"
        else
            fail "container is not running"
        fi

        # MITM process + listening port
        if pgrep -f "config_$name" > /dev/null || pgrep -f "index.js.*$name" > /dev/null; then
            pass "MITM process is running"
        else
            fail "no MITM process found for $name"
        fi
        if ss -tln | grep -q ":$port "; then
            pass "something is listening on port $port"
        else
            fail "nothing listening on port $port"
        fi

        # MITM log folders exist (these get used by MITM every login)
        for sub in sessions login_attempts logins; do
            if [ -d "$MITM_DATA/$name/$sub" ]; then
                pass "$MITM_DATA/$name/$sub exists"
            else
                fail "$MITM_DATA/$name/$sub is missing (MITM can't save $sub)"
            fi
        done

        # tcpdump + resource monitor
        if pgrep -f "tcpdump.*$name" > /dev/null || pgrep -f "tcpdump.*$(lxc list "$name" -c 4 --format csv 2>/dev/null | cut -d' ' -f1)" > /dev/null; then
            pass "tcpdump is running for this honeypot"
        elif pgrep -x tcpdump > /dev/null; then
            warn "tcpdump is running but not clearly tied to $name (check the filter)"
        else
            fail "tcpdump is not running"
        fi
        if pgrep -f "resource_monitor.sh.*$name" > /dev/null; then
            pass "resource_monitor.sh is running"
        elif pgrep -f resource_monitor.sh > /dev/null; then
            warn "resource_monitor.sh is running but not clearly for $name"
        else
            fail "resource_monitor.sh is not running"
        fi

        # current cycle folder files
        folder=$(ls -d "$DATA_DIR"/cycle_*/"$name" 2>/dev/null | sort -V | tail -1)
        if [ -z "$folder" ]; then
            fail "no cycle folder found under $DATA_DIR for $name"
        else
            echo "  (using $folder)"
            check_info_file "$folder/info.txt" no
            if [ -s "$folder/resources.csv" ]; then
                rows=$(wc -l < "$folder/resources.csv")
                pass "resources.csv has $rows lines"
            else
                fail "resources.csv is missing or empty"
            fi
            if [ -f "$folder/network.pcap" ]; then
                pass "network.pcap exists ($(du -h "$folder/network.pcap" | cut -f1))"
            else
                fail "network.pcap is missing"
            fi
            if [ -f "$folder/auth.log.latest" ]; then
                pass "auth.log has been copied to the host"
            else
                warn "auth.log not copied yet (is copy_logs2.sh scheduled?)"
            fi
        fi
        port=$((port + 1))
    done

    echo ""
    echo "== log copying schedule =="
    if crontab -l 2>/dev/null | grep -q copy_logs; then
        pass "copy_logs is in root's crontab"
    elif pgrep -f copy_logs > /dev/null; then
        pass "copy_logs is running as a loop"
    else
        warn "copy_logs2.sh doesn't look scheduled; logs only get copied at export"
    fi
}

# ---------- checks on info.txt ----------
# $1 = path, $2 = "yes" if end time should be there
check_info_file() {
    info=$1
    if [ ! -f "$info" ]; then
        fail "info.txt is missing"
        return
    fi
    for word in pii ticket cycle start; do
        if grep -qi "$word" "$info"; then
            pass "info.txt has $word"
        else
            fail "info.txt has no '$word' line"
        fi
    done
    if [ "$2" = "yes" ]; then
        if grep -qi "end" "$info"; then
            pass "info.txt has end time"
        else
            fail "info.txt has no end time"
        fi
    fi
}

# ---------- checks after export_logs.sh ----------
after_checks() {
    if [ -z "$CYCLE" ]; then
        echo "Usage: $0 after <cycle number>"
        exit 1
    fi

    echo ""
    echo "== leftover processes (should all be stopped) =="
    if pgrep -x tcpdump > /dev/null; then
        fail "tcpdump is still running after export"
    else
        pass "tcpdump is stopped"
    fi
    if pgrep -f "resource_monitor.sh" > /dev/null; then
        fail "resource_monitor.sh is still running after export"
    else
        pass "resource_monitor.sh is stopped"
    fi
    if pgrep -f "node.*index.js" > /dev/null; then
        fail "a MITM (node index.js) process is still running after export"
    else
        pass "MITM processes are stopped"
    fi

    echo ""
    echo "== archive for cycle $CYCLE =="
    archive=""
    for dir in "$EXPORT_DIR" "$DATA_DIR"; do
        for ext in tar.gz tgz zip; do
            found=$(ls "$dir"/*cycle*"$CYCLE"*."$ext" 2>/dev/null | head -1)
            if [ -n "$found" ] && [ -z "$archive" ]; then
                archive=$found
            fi
        done
    done
    if [ -z "$archive" ]; then
        fail "no archive found for cycle $CYCLE in $EXPORT_DIR or $DATA_DIR"
        echo "  (here is what is in $EXPORT_DIR:)"
        ls -la "$EXPORT_DIR" 2>/dev/null
        return
    fi
    pass "found archive $archive"

    tmp=$(mktemp -d)
    case "$archive" in
        *.zip) unzip -q "$archive" -d "$tmp" ;;
        *)     tar -xzf "$archive" -C "$tmp" ;;
    esac

    for name in "${CONTAINERS[@]}"; do
        echo ""
        echo "== $name in cycle $CYCLE archive =="
        folder=$(find "$tmp" -type d -name "$name" | head -1)
        if [ -z "$folder" ]; then
            fail "no $name folder inside the archive"
            continue
        fi
        check_info_file "$folder/info.txt" yes

        # cycle number in info.txt should match
        if grep -qi "cycle.*\b$CYCLE\b" "$folder/info.txt"; then
            pass "info.txt says cycle $CYCLE"
        else
            fail "info.txt cycle number doesn't match $CYCLE"
        fi

        # resources.csv: one row per minute
        if [ -s "$folder/resources.csv" ]; then
            pass "resources.csv has $(wc -l < "$folder/resources.csv") lines"
        else
            fail "resources.csv missing or empty"
        fi

        # pcap should open and have packets
        if [ -f "$folder/network.pcap" ]; then
            packets=$(tcpdump -r "$folder/network.pcap" 2>/dev/null | wc -l)
            if [ "$packets" -gt 0 ]; then
                pass "network.pcap opens and has $packets packets"
            else
                fail "network.pcap is empty or broken (was tcpdump stopped with kill -9?)"
            fi
        else
            fail "network.pcap missing"
        fi

        # host copies of container logs
        if [ -f "$folder/auth.log.latest" ]; then
            pass "auth.log copied"
        else
            fail "auth.log missing"
        fi
        if [ -f "$folder/commands.log.latest" ]; then
            pass "commands.log copied"
        else
            warn "commands.log missing (ok if nothing writes it anymore since MITM took over)"
        fi

        # MITM data moved in
        if [ -f "$(find "$folder" -name 'mitm.log' | head -1)" ]; then
            pass "mitm.log is in the cycle folder"
        else
            fail "mitm.log missing"
        fi
        for sub in sessions login_attempts logins; do
            if [ -n "$(find "$folder" -path "*$sub*" | head -1)" ]; then
                pass "MITM $sub data is in the cycle folder"
            else
                warn "no MITM $sub data (ok only if nobody logged in this cycle)"
            fi
        done
    done
    rm -rf "$tmp"

    echo ""
    echo "== cycle counter =="
    if [ -f "$CYCLE_FILE" ]; then
        now=$(grep -o '[0-9]\+' "$CYCLE_FILE" | head -1)
        if [ "$now" = "$((CYCLE + 1))" ]; then
            pass "cycle.txt went up to $now"
        else
            fail "cycle.txt says '$now', expected $((CYCLE + 1))"
        fi
    else
        fail "$CYCLE_FILE is missing"
    fi

    echo ""
    echo "== ready for the next cycle? =="
    for name in "${CONTAINERS[@]}"; do
        for sub in sessions login_attempts logins; do
            if [ -d "$MITM_DATA/$name/$sub" ]; then
                pass "$MITM_DATA/$name/$sub still exists for next cycle"
            else
                fail "$MITM_DATA/$name/$sub was moved/deleted - MITM can't log next cycle"
            fi
        done
    done
}

# ---------- PII label in info.txt matches the random assignment ----------
assignment_checks() {
    echo ""
    echo "== info.txt PII level matches assignments.tsv (randomization) =="
    if [ ! -f "$ASSIGNMENTS_FILE" ]; then
        warn "$ASSIGNMENTS_FILE not found, can't compare"
        return
    fi
    for name in "${CONTAINERS[@]}"; do
        folder=$(ls -d "$DATA_DIR"/cycle_*/"$name" 2>/dev/null | sort -V | tail -1)
        line=$(grep "$name" "$ASSIGNMENTS_FILE" | tail -1)
        level=""
        for l in control low medium high; do
            if echo "$line" | grep -qi "$l"; then
                level=$l
            fi
        done
        if [ -z "$level" ]; then
            warn "$name: no treatment found in assignments.tsv"
        elif grep -i "pii" "$folder/info.txt" 2>/dev/null | grep -qi "$level"; then
            pass "$name: assigned $level and info.txt says $level"
        else
            fail "$name: assigned $level but info.txt says: $(grep -i pii "$folder/info.txt" 2>/dev/null)"
        fi
    done
}

# ---------- optional: ticket count really matches the label ----------
ticket_checks() {
    if [ -z "$TICKET_DIR" ]; then
        return
    fi
    echo ""
    echo "== ticket count matches info.txt (catches randomization mismatch) =="
    for name in "${CONTAINERS[@]}"; do
        folder=$(ls -d "$DATA_DIR"/cycle_*/"$name" 2>/dev/null | sort -V | tail -1)
        expected=$(grep -i ticket "$folder/info.txt" 2>/dev/null | grep -o '[0-9]\+' | head -1)
        actual=$(lxc exec "$name" -- sh -c "ls $TICKET_DIR 2>/dev/null | wc -l")
        if [ "$expected" = "$actual" ]; then
            pass "$name: info.txt says $expected tickets, container has $actual"
        else
            fail "$name: info.txt says '$expected' tickets but container has $actual"
        fi
    done
}

# ---------- main ----------
if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root (sudo)."
    exit 1
fi

if [ "$MODE" = "live" ]; then
    live_checks
    assignment_checks
    ticket_checks
elif [ "$MODE" = "after" ]; then
    after_checks
else
    echo "Usage: $0 live   OR   $0 after <cycle number>"
    exit 1
fi

echo ""
echo "=============================="
echo "PASS: $PASSED   FAIL: $FAILED   WARN: $WARNED"
echo "=============================="
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi

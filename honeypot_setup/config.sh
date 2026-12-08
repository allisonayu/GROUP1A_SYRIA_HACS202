#!/bin/bash
# settings used by all our scripts

CONTAINERS=("workstation1" "workstation2" "workstation3" "workstation4")
PII_LEVELS=("control" "low" "medium" "high")
TICKET_MINS=(0 10 60 200)
TICKET_MAXS=(0 25 100 300)
CONTAINER_IPS=("172.20.0.11" "172.20.0.12" "172.20.0.13" "172.20.0.14")
DECOY_PASSWORD_FILE=/etc/honeypot-decoy-password

USERNAME="helpdesk"
TICKETS_DIR="/home/helpdesk/tickets"

DATA_DIR="/var/honeypot_data"
EXPORT_DIR="/var/honeypot_exports"
CYCLE_FILE="/var/honeypot_data/cycle.txt"

SCRIPTS_DIR="/home/aces/scripts"
STATE_DIR="$SCRIPTS_DIR/state"
ASSIGNMENTS_FILE="$STATE_DIR/assignments.tsv"
PYTHON="/usr/bin/python3"

SNAPSHOT_NAME="prepared"
IDLE_TIMEOUT=600
SESSION_TIMEOUT=3600
CYCLE_TIMEOUT=86400
MIN_FREE_MB=2048
ALERT_EMAIL="rcolling@terpmail.umd.edu"

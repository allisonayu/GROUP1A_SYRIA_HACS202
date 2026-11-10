#!/bin/bash
# settings used by all our scripts

CONTAINERS=("workstation1" "workstation2" "workstation3" "workstation4")
PII_LEVELS=("control" "low" "medium" "high")
CONTAINER_IPS=("172.20.0.11" "172.20.0.12" "172.20.0.13" "172.20.0.14")
PASSWORDS=("123456" "password" "User")

USERNAME="helpdesk"
TICKETS_DIR="/home/helpdesk/tickets"

DATA_DIR="/var/honeypot_data"
EXPORT_DIR="/var/honeypot_exports"
CYCLE_FILE="/var/honeypot_data/cycle.txt"

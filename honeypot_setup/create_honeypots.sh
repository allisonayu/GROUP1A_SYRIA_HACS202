#!/bin/bash
# makes our 4 honeypot containers
# run with: sudo ./create_honeypots.sh

# [EDIT] /root/master/ has been filled with folders to look like root directory on an HR ticketing service 
# This script copies that layout for each container to use
templateDirectory="/root/master"

set -euo pipefail

source "$(dirname "$0")/config.sh"
IFS= read -r DECOY_PASSWORD < "$DECOY_PASSWORD_FILE"
[ -n "$DECOY_PASSWORD" ] || exit 1
PASSWORDS=()
for _decoy in "${CONTAINERS[@]}"; do PASSWORDS+=("$DECOY_PASSWORD"); done
unset _decoy DECOY_PASSWORD

if [ "${#CONTAINERS[@]}" -ne "${#PASSWORDS[@]}" ] || [ "${#CONTAINERS[@]}" -ne "${#CONTAINER_IPS[@]}" ]; then
    echo "check container names, IPs, and passwords in config.sh" >&2
    exit 1
fi
[ -d "$templateDirectory" ] || { echo "$templateDirectory is missing" >&2; exit 1; }
CURR_DIR="$(cd -- "$(dirname "$0")" && pwd)"

# MITM logs every command typed. it runs on the host

for i in "${!CONTAINERS[@]}"; do
    NAME="${CONTAINERS[$i]}"
    IP="${CONTAINER_IPS[$i]}"
    PASS="${PASSWORDS[$i]}"
    [ -n "$PASS" ] || { echo "$NAME needs a password" >&2; exit 1; }
    if lxc info "$NAME" >/dev/null 2>&1; then
        echo "$NAME exists, skipping"
        continue
    fi
    echo "Making $NAME..."
    
    # make the container and give it a fixed IP
    lxc launch ubuntu:22.04 "$NAME"
    lxc config device override "$NAME" eth0 ipv4.address=$IP
    # [EDIT] Coping the master directory template and all its subfolders into the container 
    tar -C "$templateDirectory" -cf - . | lxc exec "$NAME" -- tar -C / --no-overwrite-dir -xf -
    lxc restart "$NAME"
    READY=0
    for _ in $(seq 30); do
        if lxc exec "$NAME" -- test -f /etc/os-release; then READY=1; break; fi
        sleep 2
    done
    [ "$READY" -eq 1 ] || { echo "$NAME did not start" >&2; exit 1; }

    # install ssh
    lxc exec "$NAME" -- apt-get update
    lxc exec "$NAME" -- apt-get install -y openssh-server rsyslog

    # make the user attackers log into with a weak password
    lxc exec "$NAME" -- useradd -m -s /bin/bash "$USERNAME"
    printf '%s:%s\n' "$USERNAME" "$PASS" root "$PASS" | lxc exec "$NAME" -T -- chpasswd -c SHA512

    # turn on password login for ssh
    lxc exec "$NAME" -- bash -c "echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-honeypot.conf"
    printf "%s\n" "PermitRootLogin yes" | lxc exec "$NAME" -T -- tee /etc/ssh/sshd_config.d/00-decoy-root.conf >/dev/null
    lxc exec "$NAME" -- sshd -t
    lxc exec "$NAME" -- systemctl reload ssh
    lxc exec "$NAME" -- hostnamectl set-hostname hrdesk
    lxc exec "$NAME" -- sed -i "s/\b$NAME\b/hrdesk/g" /etc/hosts
    lxc exec "$NAME" -- /usr/sbin/sshd -t
    lxc exec "$NAME" -- systemctl restart ssh

    # make the tickets folder
    lxc exec "$NAME" -- mkdir -p "$TICKETS_DIR"
    lxc exec "$NAME" -- chown -R "$USERNAME":"$USERNAME" /home/"$USERNAME"

    # keep /var/log/commands.log for the old export script
    lxc exec "$NAME" -- touch /var/log/commands.log
    lxc exec "$NAME" -- chmod 600 /var/log/commands.log

    echo "$NAME done (user: $USERNAME)"
    lxc stop "$NAME"
    lxc snapshot "$NAME" clean
    lxc start "$NAME"
done

lxc list

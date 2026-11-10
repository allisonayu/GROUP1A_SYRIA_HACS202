#!/bin/bash
# makes our 3 honeypot containers
# run with: sudo ./create_honeypots.sh

# [EDIT] /root/master/ has been filled with folders to look like root directory on an HR ticketing service 
# This script copies that layout for each container to use
templateDirectory="/root/master/*"

source "$(dirname "$0")/config.sh"

# this file logs every command typed. it gets copied into each container
echo 'export PROMPT_COMMAND="echo \$(date) \$(history 1) >> /var/log/commands.log"' > cmdlog.sh

for i in 0 1 2 3; do
    NAME="${CONTAINERS[$i]}"
    IP="${CONTAINER_IPS[$i]}"
    PASS="${PASSWORDS[$i]}"
    echo "Making "$NAME"..."
    
    # make the container and give it a fixed IP
    lxc launch ubuntu:22.04 "$NAME"
    lxc config device override "$NAME" eth0 ipv4.address=$IP
    # [EDIT] Coping the master directory template and all its subfolders into the container 
    lxc file push -r "$templateDirectory" "$NAME"
    lxc restart "$NAME"
    sleep 20

    # install ssh
    lxc exec "$NAME" -- apt-get update
    lxc exec "$NAME" -- apt-get install -y openssh-server rsyslog

    # make the user attackers log into with a weak password
    lxc exec "$NAME" -- useradd -m -s /bin/bash "$USERNAME"
    lxc exec "$NAME" -- bash -c "echo '"$USERNAME":"$PASS"' | chpasswd"

    # turn on password login for ssh
    lxc exec "$NAME" -- bash -c "echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/00-honeypot.conf"
    lxc exec "$NAME" -- systemctl restart ssh

    # make the tickets folder
    lxc exec "$NAME" -- mkdir -p "$TICKETS_DIR"
    lxc exec "$NAME" -- chown -R "$USERNAME":"$USERNAME" /home/"$USERNAME"

    # save every command typed into /var/log/commands.log
    lxc exec "$NAME" -- touch /var/log/commands.log
    lxc exec "$NAME" -- chmod 622 /var/log/commands.log
    lxc file push cmdlog.sh "$NAME"/etc/profile.d/cmdlog.sh

    echo "$NAME done (user: $USERNAME, password: $PASS)"
    lxc snapshot "$NAME" clean 
done

lxc list

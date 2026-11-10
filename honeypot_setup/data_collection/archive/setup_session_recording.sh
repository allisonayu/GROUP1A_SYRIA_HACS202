#!/bin/bash
# installs recording wrapper (honeypot_session.sh) into every honeypot

# load settings from config.sh
source "$(dirname "$0")/../config.sh"
CURR_DIR="$(dirname "$0")"

# for each honeypot container
for NAME in "${CONTAINERS[@]}"; do
  echo "setting up $NAME"

  # copy wrapper from host into container
  # --mode 755: everyone can run it but only owner can edit
  # --uid 0 --gid 0: make root owner so attacker can't change it
  lxc file push "$CURR_DIR/honeypot_session.sh" "$NAME/usr/local/bin/honeypot_session.sh" --mode 755 --uid 0 --gid 0

  # make folder inside container to store all recordings
  # 1733: anyone can add files, nobody can list folder/delete other ppl's files
  lxc exec "$NAME" -- mkdir -p /var/log/sessions
  lxc exec "$NAME" -- chmod 1733 /var/log/sessions

  # tell ssh to run wrapper for every login
  lxc exec "$NAME" -- bash -c "echo 'ForceCommand /usr/local/bin/honeypot_session.sh' > /etc/ssh/sshd_config.d/01-session-record.conf"

  # restart ssh so new setting takes effect
  lxc exec "$NAME" -- systemctl restart ssh
done

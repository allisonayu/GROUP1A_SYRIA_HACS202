#!/bin/bash
# writes one MITM config file per honeypot
# MITM config files are identifcal excep for container name, IP, port, and log folders

# load container names and IPs from config.sh
source "$(dirname "$0")/../config.sh"

# where finished config files are saved
CURR_DIR="$(dirname "$0")"

#${CONTAINERS[@]} gives pos 0,1,2,3 of container list
for i in "${!CONTAINERS[@]}"; do
  NAME="${CONTAINERS[$i]}" # e.g., workstation1
  IP="${CONTAINER_IPS[$i]}"
  PORT=$((10001+i))

  # make this honeypot's own log folders
  mkdir -p /root/MITM_data/$NAME/sessions
  mkdir -p /root/MITM_data/$NAME/login_attempts
  mkdir -p /root/MITM_data/$NAME/logins

  cp "$CURR_DIR/mitm_template.js" "$CURR_DIR/config_$NAME.js"
  # copy template and swap each placeholder for this honeypot's vals
  # sed "s/old/new/g" means replace every "old" with "new"
  sed -i "s/__NAME__/$NAME/g" "$CURR_DIR/config_$NAME.js"
  sed -i "s/__IP__/$IP/g" "$CURR_DIR/config_$NAME.js"
  sed -i "s/__PORT__/$PORT/g" "$CURR_DIR/config_$NAME.js"

  echo "wrote config_$NAME.js (port $PORT)"
done

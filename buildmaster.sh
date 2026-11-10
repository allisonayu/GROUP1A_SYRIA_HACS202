#!/usr/bin/env bash
#
set -euo pipefail

# The master directory lives in root's home folder on the current
# container, next to /root/containers. It is kept in its own folder
# rather than directly in /, so the fake HR folders never mix with this
# container's real /etc, /opt, /srv and /var. Change this one line to
# move it somewhere else.
master_dir="/root/master"

echo "Building master directory at ${master_dir}"

# The HR application itself. Incase we want to write it.
mkdir -p "${master_dir}/opt/hrdesk/bin"
mkdir -p "${master_dir}/opt/hrdesk/app"

# Settings files for the HR application.
mkdir -p "${master_dir}/etc/hrdesk"

# The data the server provides. Tickets are split by status, the way a
# real help desk would sort them. 
mkdir -p "${master_dir}/srv/hrdesk/tickets/open"
mkdir -p "${master_dir}/srv/hrdesk/tickets/closed"
mkdir -p "${master_dir}/srv/hrdesk/tickets/archived"
mkdir -p "${master_dir}/srv/hrdesk/attachments"
mkdir -p "${master_dir}/srv/hrdesk/employees"
mkdir -p "${master_dir}/srv/hrdesk/policies"
mkdir -p "${master_dir}/srv/hrdesk/exports"

# Application logs and old backups. Might want to forge them for realism.
mkdir -p "${master_dir}/var/log/hrdesk"
mkdir -p "${master_dir}/var/backups/hrdesk"

echo "Done. Folders created:"

# List every folder in the newly created master directory.
find "${master_dir}" -type d | sort

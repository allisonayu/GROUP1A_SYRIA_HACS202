#!/bin/bash
# Summary: Moves the honeypot cycle archives from /var/honeypot_exports to the shared
# Google Drive folder, then frees space on the VM. Each archive, and its unpacked cycle
# folder in /var/honeypot_data, is deleted only after Drive has a verified copy.
# It also copies the health check's alerts to Drive so the Colab notebook can show them.
# Cron runs this as root daily at 11:00 UTC (6 AM Eastern).
#
# To test without changing anything:  sudo DRY_RUN=1 ~/scripts/upload_exports.sh
# A dry run only reports what would be uploaded or deleted. Nothing is moved or deleted.

# Stops the script on any error, unset variable, or failed command in a pipe.
set -euo pipefail

# Where export_logs.sh saves the cycle archives.
SOURCE_DIR="/var/honeypot_exports"

# Where each cycle's unpacked folder lives. Its cycle.txt holds the number of the cycle being recorded now.
DATA_DIR="/var/honeypot_data"

# Where the hourly health check writes its alert files.
ALERTS_DIR="/home/aces/scripts/state/alerts"

# The Google Drive folders the archives and alerts go to.
DESTINATION="gdrive:honeypot_exports"
ALERTS_DESTINATION="gdrive:honeypot_alerts"

# The file where every run records what it did.
LOG_FILE="/var/log/honeypot_upload.log"

# A lock file that keeps two runs from overlapping.
LOCK_FILE="/run/honeypot_upload.lock"

# 1 means report only. Anything else means really upload and delete.
DRY_RUN="${DRY_RUN:-0}"

# Settings shared by every rclone command:
#   --transfers 1 sends one file at a time, because several at once stalled on this network.
#   --timeout 5m waits long enough for Google to confirm large files.
#   --log-level INFO writes each file uploaded or deleted to the log.
RCLONE_OPTIONS=(--transfers 1 --timeout 5m --log-file "$LOG_FILE" --log-level INFO)
if [ "$DRY_RUN" = "1" ]; then
    RCLONE_OPTIONS+=(--dry-run)
fi

# Writes one timestamped line to the log file and to the screen.
log() {
    echo "$(date --iso-8601=seconds) $1" | tee -a "$LOG_FILE"
}

# Opens the lock file and tries to take the lock. If an earlier run still holds it, this run logs that and stops.
exec 9>"$LOCK_FILE"
if ! flock --nonblock 9; then
    log "An earlier upload is still running, so this run is skipped."
    exit 0
fi

log "Starting upload (dry run: $DRY_RUN)."

# Step 1: move the cycle archives to Drive.
# rclone looks for each archive in Drive by size and checksum. A new archive is uploaded,
# verified, and then deleted from the VM. An archive Drive already has is just deleted from the VM.
# Only cycle_*.tar.gz is moved. The bootstrap_*.tar.gz backup must stay on the VM, because
# lifecycle.py's verify-initial-backup checks for it here.
# --min-age 5m skips any archive changed in the last 5 minutes, in case it is still being written.
rclone move "$SOURCE_DIR" "$DESTINATION" \
    --include "cycle_*.tar.gz" \
    --min-age 5m \
    "${RCLONE_OPTIONS[@]}"

# Step 2: delete each unpacked cycle folder whose archive is in Drive.
# An archive contains its whole cycle folder, so deleting the folder loses nothing.
# The cycle being recorded now, and any cycle without an archive in Drive, is left alone.
CURRENT_CYCLE=$(cat "$DATA_DIR/cycle.txt")
if ! [[ "$CURRENT_CYCLE" =~ ^[0-9]+$ ]]; then
    log "cycle.txt does not hold a cycle number ('$CURRENT_CYCLE'), so no cycle folders were deleted."
    exit 1
fi

# Lists the archive names in Drive. If the listing fails, set -e stops the script before anything is deleted.
UPLOADED=$(rclone lsf "$DESTINATION" --include "cycle_*.tar.gz")

FOLDER_COUNT=0
for CYCLE_PATH in "$DATA_DIR"/cycle_*/; do
    CYCLE_NAME=$(basename "$CYCLE_PATH")
    NUMBER="${CYCLE_NAME#cycle_}"

    # Skips anything that isn't a plain cycle number, and the cycle being recorded now.
    if ! [[ "$NUMBER" =~ ^[0-9]+$ ]] || [ "$NUMBER" -ge "$CURRENT_CYCLE" ]; then
        continue
    fi

    # grep -qx answers yes or no: does Drive have an archive with exactly this name?
    if grep -qx "$CYCLE_NAME.tar.gz" <<< "$UPLOADED"; then
        if [ "$DRY_RUN" = "1" ]; then
            log "Dry run: would delete $CYCLE_PATH"
        else
            rm -rf -- "$CYCLE_PATH"
            log "Deleted $CYCLE_PATH; its archive is in Drive."
        fi
        FOLDER_COUNT=$((FOLDER_COUNT + 1))
    fi
done

if [ "$DRY_RUN" = "1" ]; then
    log "Dry run: $FOLDER_COUNT cycle folders would be deleted."
else
    log "$FOLDER_COUNT cycle folders deleted."
fi

# Step 3: copy the health alerts to Drive so the Colab notebook can show them. Alerts are never deleted.
if [ -d "$ALERTS_DIR" ]; then
    rclone copy "$ALERTS_DIR" "$ALERTS_DESTINATION" \
        --include "*.json" \
        "${RCLONE_OPTIONS[@]}"
fi

log "Upload finished."

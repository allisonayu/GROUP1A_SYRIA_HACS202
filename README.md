# HR honeypots

Four workstations run the same HR environment. Each group cycle shuffles control, low, medium and high across the four private IPs. The ticket counts are 0, 10–25, 60–100 and 200–300. The assignment, exact count, source hashes and original honey are saved with the cycle. All host logs use UTC.

A group recycle waits until no admitted attacker is active. If one visitor leaves while another workstation is occupied, the finished workstation stays closed until the active visitor leaves or times out. This preserves one of each condition without interrupting another visitor. An idle visitor is disconnected after 10 minutes; a visitor can stay at most one hour. A cycle without a completed visit is recycled after 24 hours. These values are in honeypot_setup/config.sh.

The course MITM allows access after three password attempts and locks each workstation to the first admitted IP. The helpdesk account also receives a shuffled common password at reset. The MITM barrier, not password difficulty, controls admission. The post-access hook is unused. Users find the same ticket path through the normal login message.

## Running it

Use sudo for maintenance commands.

- `systemctl status honeypot-lifecycle` shows the lifecycle.
- `journalctl -u honeypot-lifecycle -o short-iso-precise` shows its output.
- `systemctl stop honeypot-lifecycle` stops collection and preserves the cycle.
- `systemctl start honeypot-lifecycle` recovers the saved state and starts again.
- `systemctl status honeypot-health.timer` shows the hourly health timer.
- `python3 /home/aces/scripts/lifecycle.py health` writes and displays the current health report.

Do not run start_collectors.sh or export_logs.sh while the lifecycle service is managing the group. Do not reset a single workstation; use the group lifecycle. Existing archive names are never overwritten. Failed copies, incomplete recordings and failed archives block reset.

Scripts are under /home/aces/scripts. Live cycle data and lifecycle logs are under /var/honeypot_data. Permanent compressed cycles are under /var/honeypot_exports. State is under /home/aces/scripts/state. Code is separate from collected data. The original snapshots and before-setup snapshots have been preserved.

Each workstation's cycle folder contains its condition/count metadata, the original honey and hashes, MITM stdout/stderr and recordings, structured session events, auth/legacy logs, packet capture, resource samples, file-event and audit logs, guest journal, exit reason, and network-counter snapshots. A normal file log inside the container is not trusted as the primary source. Host-side MITM/audit data are the primary records.

## Reading the data

Keep cycles labelled private-validation out of hypothesis tests. Operational failures and administrative stops are not normal completed visits.

Command-line counts come from structured MITM events. They are not counts of every program invocation; an interactive line can launch several programs. File metrics count successful audit syscalls involving the honey, not proven copies or exfiltrated records. Network counters include SSH output and other container traffic. Transfer-command classifications are heuristics. None of those measures alone proves that PII left the system. Repeated source IPs may represent a proxy or several people, not one person.

Keep the quantity stable within a cycle. Moving or deleting tickets while a visitor is present would change the treatment. The original proposal's live ticket-processing paragraph should be revised to match this rule. This setup measures behavior after compromise and discovery; ticket quantity is not visible before login.

The proposal should also be updated from three honeypots to four workstations, with the approved control condition and shuffled assignments. Reconcile group recycling with the TA's expectation of per-session recycling during the deployment check. Manual morning/evening review and interpretation of statistical results remain team responsibilities.

## Deployment hold

The host firewall remains in private testing mode (MODE=3), and the public-IP mapping is empty. Do not put example wiki addresses into ipconf. Verify the group's actual assigned addresses in the lab portal and complete the TA checklist before public release.

Health checks write state/health.json and queue problem reports in state/alerts. The school email recipient is configured, but this VM currently has no mail transport. Queued alerts are not delivered email. Configure and verify an approved mail relay before relying on email notification.

Boot startup is enabled through systemd. A service restart is part of validation; a full VM/platform reboot still needs to be demonstrated during the deployment check. Use the ACES platform's documented shutdown/restart procedure when restarting the solution.

The scripts in data_collection/archive are retired versions and are not used by the lifecycle.

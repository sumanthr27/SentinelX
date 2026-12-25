# Playbook: Privilege Escalation (MITRE T1548 / T1078)

## Indicators
- Unexpected Linux sudo commands launching interactive shells (/bin/bash, /bin/sh) as oot.
- Windows Security Event ID 4672 (Special privileges assigned to new logon) on domain controllers or admin accounts.

## Immediate Containment (Requires Analyst Approval)
1. Isolate the affected host from the corporate network if unauthorized access is confirmed.
2. Suspend the compromised account and invalidate Kerberos tickets / SSH keys.
3. Capture volatile evidence (running processes, open network sockets, recent bash history).

## Investigation Steps
1. Correlate with authentication logs in the preceding 30 minutes to identify the initial access vector.
2. Audit newly created local users, cron jobs, scheduled tasks, or SSH uthorized_keys.
3. Inspect outbound connections from the compromised host for command-and-control (C2) beacons.

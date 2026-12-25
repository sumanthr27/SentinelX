# Playbook: Data Exfiltration & C2 Traffic (MITRE T1041 / T1071)

## Indicators
- Repeated large outbound transfers (>= 500 KB per flow) to external IPs on non-standard ports (e.g., 4444).
- Matches with Threat Intelligence C2 servers or exfiltration domains.

## Immediate Containment (Requires Analyst Approval)
1. Block outbound traffic to the destination C2 IP/domain at the firewall/proxy.
2. Isolate the source internal host (e.g., endpoint quarantine) pending forensic triage.
3. Preserve firewall flow logs and packet captures for legal/compliance review.

## Investigation Steps
1. Identify the exact process on the internal host initiating connections to the external IP/port.
2. Calculate total bytes transferred out and determine which sensitive files or databases the host can access.
3. Check whether other internal endpoints are communicating with the same destination IOC.

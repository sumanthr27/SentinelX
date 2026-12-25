# Playbook: Brute Force & Credential Stuffing (MITRE T1110)

## Indicators
- 5 or more failed SSH or Windows logon (Event ID 4625) attempts from the same source IP.
- High-severity escalation if followed by a successful login (Event ID 4624 or SSH Accepted password).

## Immediate Containment (Requires Analyst Approval)
1. Temporarily block the offending source IP at the perimeter firewall or WAF.
2. Reset credentials and revoke active sessions for any targeted account that had a successful login.
3. Enforce MFA on SSH and RDP accounts.

## Investigation Steps
1. Verify whether the source IP matches Threat Intelligence IOCs (Tor exit nodes, botnets, known scanners).
2. Check if the successful login was followed by privilege escalation (sudo or Event ID 4672).
3. Review authentication logs on other servers for the same source IP to check lateral spread.
4. Confirm with the account owner if the login attempt was authorized.

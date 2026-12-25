# Playbook: Suspicious Off-Hours Admin Data Export (MITRE T1078 / T1567)

## Indicators
- Sensitive API data exports (/api/admin/export-users) occurring between 00:00 and 05:59 UTC.
- Requests originating from external or Threat Intelligence-flagged IPs.

## Immediate Containment (Requires Analyst Approval)
1. Revoke the user's API tokens, session cookies, and OAuth refresh tokens.
2. Temporarily restrict access to admin export endpoints.
3. Notify the Privacy/Security Lead if personally identifiable information (PII) was exported.

## Investigation Steps
1. Contact the account owner out-of-band to verify if they performed the export.
2. Inspect web application access logs for additional requests from the same source IP or session ID.
3. Review recent authentication history for impossible travel or brute-force attempts on the account.

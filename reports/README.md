# Security Reports

Practice reports in the format a SOC analyst uses. The phishing email and the SSH
log are made-up samples. The two vulnerability reports cover real CVEs and cite
NVD, CISA, and vendor advisories.

## Reports

| Report | Type | Topic |
|---|---|---|
| [Log4Shell Threat Report](log4shell-threat-report.md) | Threat intelligence | CVE-2021-44228, the Apache Log4j RCE. |
| [Phishing Email Analysis](phishing-email-analysis.md) | Investigation | A credential-harvesting phishing email, headers to IOCs. |
| [CVE Brief: Citrix Bleed](cve-brief-citrix-bleed.md) | Vulnerability brief | CVE-2023-4966, session-token theft that bypasses MFA. |

## Related

- [SSH Incident Report](../projects/log-analyzer/INCIDENT-REPORT.md): a findings
  report built from my own log analyzer tool.

## Planned

- Network traffic (PCAP) investigation.

## How I write these

1. Start from primary sources (NVD, CISA, vendor advisories).
2. Confirm the facts: versions, scores, dates, indicators.
3. Structure the report: summary first, then details, then actions.
4. Map activity to MITRE ATT&CK where it fits.
5. Cite every source so the work can be checked.

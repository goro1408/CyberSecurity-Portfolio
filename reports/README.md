# Security Reports

Research and analysis I have written in the format a SOC analyst uses on the job.
These show the fundamentals that matter for the role: reading primary sources,
investigating, and writing a clear report that someone can act on.

Each report cites its sources. Facts come from primary references such as NVD,
CISA, and vendor advisories, not from memory.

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

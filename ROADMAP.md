# Roadmap and Backlog

Open improvements for this portfolio, ranked. I review this list regularly, pick
from the top, and check items off. This is how the portfolio keeps improving.

Last reviewed: 2026-12-02

## Priority 1: quality and trust

- [ ] Raise test coverage to the network-facing logic (port parsing is done;
      add tests for the ZIP crack path and the DNS candidate builder).
- [x] Add CI that runs the test suite on every push.
- [ ] Add a top-level "Run the tests" line to the main README.

## Priority 2: depth that stands out

- [ ] Add a phishing email analysis report (header analysis, defanged URLs,
      IOCs, verdict).
- [ ] Add a network traffic (PCAP) investigation report from a public capture.
- [ ] Add a brief on a current high-profile CVE, refreshed over time.
- [ ] Add one tool that chains a real workflow, not a single primitive (for
      example an enumeration script that combines host and port discovery).

## Priority 3: polish

- [ ] Document the hash tool's limits (it identifies NTLM/MD4 but cracks only the
      MD5 and SHA families).
- [ ] Tighten exception handling in the ZIP tool.
- [ ] Add a short "skills" index that maps each project to a security domain.

## Done

- [x] Expand all four original tools with real features.
- [x] Add four new tools (log analyzer, hash tool, subdomain enum, generator).
- [x] Add a unit test suite.
- [x] Add a Tier 1 incident findings report.
- [x] Add a Log4Shell threat intelligence report, sourced from NVD and CISA.
- [x] Add quality standards (CONTRIBUTING.md) and this roadmap.

## How I review

1. Re-read CONTRIBUTING.md.
2. Run the test suite.
3. Check each project against the Definition of Done.
4. Update this file: check off what is complete, add any new gaps found.
5. Pick the top open item and do it.

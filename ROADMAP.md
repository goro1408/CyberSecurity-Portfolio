# Roadmap

Open work for this portfolio, most useful first.

Last reviewed: 2026-12-27

## Next

- [ ] Log analyzer: count logins from IPv6 addresses and "message repeated"
      lines. Today it misses them without a warning.
- [ ] Log4Shell report: add a second detection pattern. The current regex misses
      the obfuscated payloads that the report says to hunt for.
- [ ] Citrix Bleed report: change the report ID, which looks like a real CVE
      number, and link the CISA advisory (AA23-325A) for the indicators.
- [ ] ZIP recovery: test an encrypted file. If the first entry is a folder or is
      not encrypted, the tool reports a wrong password as found.
- [ ] Finish the encoded PowerShell detection lab (Sysmon and Splunk) and publish
      the writeup.
- [ ] Add a network traffic (PCAP) investigation from a public capture.
- [ ] Publish the first CTF or lab writeup.
- [ ] Add one tool that combines host and port discovery.

## Done

- [x] Four original tools: network scanner, port scanner, password checker, ZIP
      recovery.
- [x] Four more tools: log analyzer, hash tool, subdomain enumerator, password
      generator.
- [x] Practice incident report and phishing analysis.
- [x] Log4Shell and Citrix Bleed reports, sourced from NVD and CISA.
- [x] One check script, run by GitHub Actions on every push.
- [x] Unit tests for all eight tools.
- [x] Password checker finds common words, years, and keyboard patterns.
- [x] Passphrases use the full EFF word list.

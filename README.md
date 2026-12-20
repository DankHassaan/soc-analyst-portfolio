# SOC Analyst Portfolio — Threat Detection, Network Forensics & Incident Response

Hands-on Security Operations Center (SOC) portfolio demonstrating end-to-end log ingestion, KQL detection engineering, SIEM incident triage, packet-level malware forensics, and phishing investigation.

## Portfolio Projects

| Project | Core SOC Skills Demonstrated | Tools Used |
| :--- | :--- | :--- |
| **[01. End-to-End RDP Brute-Force Detection & Incident Response](./01-sentinel-rdp-bruteforce-detection)** | Log ingestion (AMA/DCR), KQL correlation rules, MITRE ATT&CK mapping, alert tuning, Defender XDR incident triage, SIEM workbook dashboards, formal executive incident reporting | Microsoft Sentinel, Microsoft Defender XDR, KQL, Azure Monitor Agent, Windows Server 2022 |
| **[02. Network Traffic Analysis & NetSupport RAT Investigation](./02-wireshark-malware-traffic-analysis)** | PCAP triage, host/user attribution (`DHCP`/`NBNS`/`Kerberos`), ClickFix PowerShell stager detection, C2 beacon identification, threat intel enrichment | Wireshark, VirusTotal, AbuseIPDB |
| **[03. Phishing Email Header & IOC Investigation](./03-phishing-email-header-analysis)** | SMTP header parsing, `SPF`/`DKIM`/`DMARC` verification, sender spoofing & URL analysis, IOC defanging, remediation playbook | Google Admin Toolbox, VirusTotal, AbuseIPDB |

## Key Takeaways Across Investigations
* **Detection Engineering & Alert Tuning:** Built custom KQL correlation logic (`4625` -> `4624`) and tuned scheduling windows to eliminate duplicate alerting and handle Windows NLA telemetry edge cases.
* **Signal-to-Noise Separation:** Isolated malicious C2 beacons (`NetSupport Manager/1.3`) and ClickFix stagers from routine Active Directory and Windows Update traffic inside a 30,000+ packet capture.
* **Structured SOC Documentation:** Every investigation follows a standardized triage methodology (*Problem -> Tools -> Process -> Evidence -> IOCs -> Containment & Remediation*) ready for Tier 1/Tier 2 escalation.

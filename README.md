# 🛡️ SOC Analyst Portfolio
### Threat Detection • Network Forensics • Incident Response

`Microsoft Sentinel` • `Microsoft Defender XDR` • `KQL` • `Wireshark` • `VirusTotal` • `AbuseIPDB` • `MITRE ATT&CK`

> Hands-on **Security Operations Center (SOC)** investigations covering live SIEM detection engineering, packet-level malware forensics, and phishing triage—documented with full evidence, Indicators of Compromise (IOCs), and containment playbooks.

---

## 🔍 Featured Investigations

| Investigation | Focus & Core Skills | Tech Stack |
| :--- | :--- | :--- |
| **🚨 [01. RDP Brute-Force Detection & Incident Response](./01-sentinel-rdp-bruteforce-detection)** | • Live Windows log ingestion (`AMA` / `DCR`)<br>• Custom `KQL` correlation rule (`4625` → `4624`)<br>• Defender XDR incident triage & SIEM workbook<br>• Executive SOC incident report | `Microsoft Sentinel`<br>`Defender XDR`<br>`KQL`<br>`Windows Server` |
| **🦈 [02. NetSupport RAT Network Traffic Analysis](./02-wireshark-malware-traffic-analysis)** | • 30k+ packet PCAP forensic triage<br>• Victim & AD user attribution (`DHCP`/`Kerberos`)<br>• ClickFix PowerShell stager & C2 beacon detection<br>• Threat intel enrichment | `Wireshark`<br>`VirusTotal`<br>`AbuseIPDB` |
| **🎣 [03. Phishing Email Header & IOC Investigation](./03-phishing-email-header-analysis)** | • SMTP header & relay chain analysis<br>• `SPF` / `DKIM` / `DMARC` failure verification<br>• Spoofed M365 lure & defanged IOC extraction<br>• Email gateway containment playbook | `Google Admin Toolbox`<br>`VirusTotal`<br>`AbuseIPDB` |

---

## 🎯 Core SOC Capabilities Demonstrated

* **⚙️ Detection Engineering & Tuning:** Built custom `KQL` correlation rules mapped to **MITRE ATT&CK** (`T1110`, `T1078`) and tuned lookback windows to eliminate duplicate alert fatigue.
* **📡 Signal-to-Noise Filtering:** Separated active **NetSupport RAT** C2 beacons and ClickFix stagers from routine Active Directory and Windows Update traffic.
* **📋 Incident Documentation & Escalation:** Standardized every investigation (*Problem → Process → Evidence → IOCs → Remediation*) for clear Tier 1/Tier 2 handoff.

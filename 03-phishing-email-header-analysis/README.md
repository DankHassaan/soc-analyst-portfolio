# Project 3: Phishing Email Header & IOC Investigation

## 1. Problem Investigated
An urgent billing notification email purporting to be from **Microsoft 365 Billing Support** was delivered to an employee (`edward.winslow@theluckyturkey.com`), claiming a failed **$480.00 AUD** subscription renewal and demanding payment verification within 2 hours. The objective of this investigation was to inspect the raw `.eml` headers, verify email authentication controls (`SPF`, `DKIM`, `DMARC`), extract Indicators of Compromise (IOCs), enrich infrastructure via threat intelligence, and recommend email gateway remediation.

## 2. Tools & Techniques Used
* **Header Analysis:** Google Admin Toolbox Messageheader
* **Threat Intelligence:** VirusTotal, AbuseIPDB
* **Analysis Techniques:** SMTP `Received` chain tracing, sender mismatch inspection (`From` vs. `Return-Path` vs. `Reply-To`), email authentication verification (`SPF`/`DKIM`/`DMARC`), URL defanging, and social engineering lure assessment.

## 3. Investigation Process & Evidence Collected

### Step 1: Email Header & Authentication Verification (`SPF`, `DKIM`, `DMARC`)
Parsing the email through **Google Admin Toolbox Messageheader** revealed multiple authentication failures and domain spoofing indicators:
* **SPF:** `FAIL` — `mail-delivery-srv[.]xyz` (`185.220.101[.]45`) is not authorized to send on behalf of `microsoft-365-secure[.]com`.
* **DKIM:** `NONE` — No cryptographic signature present.
* **DMARC:** `FAIL` (`p=REJECT`, `sp=REJECT`) — Header `From:` domain failed alignment and authentication checks.
* **Sender Mismatch:**
  * **Display `From:`** `Microsoft 365 Billing Support <billing@microsoft-365-secure[.]com>`
  * **`Return-Path:`** `<bounce-99412@mail-delivery-srv[.]xyz>`
  * **`Reply-To:`** `<support-desk@billing-verify-portal[.]top>`

![Google Admin Toolbox Header Analysis](images/01-header-analysis.png)

### Step 2: Social Engineering Lure & Malicious URL Inspection
Inspecting the raw `.eml` payload revealed high-pressure social engineering tactics alongside a credential-harvesting URL:
* **Urgency & Financial Lure:** Threatens immediate suspension of corporate email and SharePoint within **2 hours** over an unpaid **$480.00 AUD** invoice.
* **Subdomain Spoofing & Pre-Filled Target:** Uses `login-microsoftonline-auth` as a subdomain on an unrelated `.top` domain (`billing-verify-portal[.]top`) with the victim's email pre-populated in the query string (`?user=edward.winslow@theluckyturkey.com`).

![Raw EML Headers and Phishing Body](images/02-raw-eml-url-inspection.png)

### Step 3: Threat Intelligence Enrichment (`185.220.101[.]45`)
Cross-referencing the originating mail relay IP (`185.220.101[.]45`) confirmed malicious infrastructure:
* **AbuseIPDB:** **100% Critical** Abuse Confidence Score with **7,133 reports** from 737 distinct reporters; identified as a known **Tor Exit Node** (`tor-exit-45.for-privacy.net`, `AS60729`, Berlin, Germany).
* **VirusTotal:** Flagged by **14/93 security vendors** (including BitDefender, Fortinet, CyRadar, Criminal IP) as Malicious/Phishing.

![AbuseIPDB IP Reputation](images/03-abuseipdb-ip-check.png)
![VirusTotal IP Reputation](images/04-virustotal-ip-check.png)

---

## 4. Findings & Indicators of Compromise (IOCs)

| Indicator Type | Defanged Indicator | Role / Threat Context |
| :--- | :--- | :--- |
| **Originating Relay IP** | `185.220.101[.]45` | Sending SMTP server (`AS60729`, Germany); Tor Exit Node with 100% AbuseIPDB score |
| **Sending Infrastructure** | `mail-delivery-srv[.]xyz` | Actual SMTP relay domain (`Return-Path` & `Message-ID`) |
| **Spoofed Sender** | `billing@microsoft-365-secure[.]com` | Typosquatted display `From` address (failed SPF/DMARC) |
| **Reply-To Domain** | `billing-verify-portal[.]top` | Attacker-controlled reply & credential-harvesting domain |
| **Phishing URL** | `hxxps://login-microsoftonline-auth[.]billing-verify-portal[.]top/m365/session?user=edward.winslow@theluckyturkey.com` | Fake Microsoft 365 login portal targeting `edward.winslow` |

---

## 5. Recommended Containment & Remediation Actions
1. **Email Purge & Quarantine:** Search Exchange / Defender for Office 365 message trace logs for `mail-delivery-srv[.]xyz`, `billing-verify-portal[.]top`, and `185.220.101[.]45` and soft/hard-delete any matching emails across all mailboxes.
2. **Gateway & DNS Blocking:** Block `185.220.101[.]45` at the Secure Email Gateway (SEG) and sinkhole `billing-verify-portal[.]top`, `mail-delivery-srv[.]xyz`, and `microsoft-365-secure[.]com` at the DNS/web proxy layer.
3. **DMARC Enforcement:** Enforce `p=reject` handling on inbound mail gateways so emails failing `SPF` and `DMARC` alignment are rejected prior to inbox delivery.
4. **User Verification & Session Revocation:** Check proxy/firewall logs to confirm whether `edward.winslow` clicked the phishing link; if clicked, reset credentials, revoke active Entra ID/M365 session tokens, and enforce phishing-resistant MFA (FIDO2 / Authenticator number matching).

## 6. What I Learned
* **Header Truth vs. Display Deception:** Attackers can easily spoof the display `From:` header, making `Return-Path`, `Received` hop IPs, and `Authentication-Results` (`SPF`/`DKIM`/`DMARC`) the primary sources of truth during phishing triage.
* **Infrastructure Attribution:** Checking sending IPs on AbuseIPDB and VirusTotal quickly reveals anonymization infrastructure (such as Tor exit nodes) and repeat abuse patterns that justify immediate perimeter blocking.

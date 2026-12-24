# Cyber Threat Intelligence & Hunting Briefing — 2026-12-24

> **Executive Overview:** This briefing highlights critical ongoing threats including active zero-day exploitation in Quantum CatDV and Movable Type servers, along with unpatched Windows SMB signing vulnerabilities. Security teams must prioritize immediate patching and monitor for credential abuse and session hijacking tactics.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **CRITICAL** | `EMERGENCY PATCH` | CISA Adds Active Zero-Day Exploitations in Quantum CatDV and Movable Type to KEV Catalog | Unknown / Unattributed Threat Actor | CVE-2026-125615, CVE-2026-139968, CVE-2026-144980, CVE-2026-150519... |
| 2 | **HIGH** | `PROACTIVE HUNT` | Microsoft Warns of Unpatched SMB Signing Flaw Enabling Session Tampering | Unknown / Public PoC | CVE-2026-126983 |
| 3 | **HIGH** | `BLOCK IOCs & HUNT` | WA Sync Malware Targets SMBs in APAC to Steal WhatsApp Web Sessions and Browser Cookies | WA Sync / WA Extractor | — |
| 4 | **HIGH** | `BLOCK IOCs & HUNT` | Supply Chain Script Compromises Expose DigiCert and Barnes & Noble Checkout Data | Unknown Supply Chain Threat Actor | — |
| 5 | **HIGH** | `PROACTIVE HUNT` | City of Omaha Confirms Ransomware Attack and Multi-State Cyber Incidents | INC Ransom | — |

---
## 1. [CRITICAL] CISA Adds Active Zero-Day Exploitations in Quantum CatDV and Movable Type to KEV Catalog
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Unattributed Threat Actor | **Platforms:** Quantum CatDV Server, Six Apart Movable Type, Movable Type Advanced, Movable Type AMI, PowerCMS Cloud

CISA added four actively exploited vulnerabilities impacting Quantum CatDV Server and Six Apart Movable Type to its Known Exploited Vulnerabilities (KEV) catalog. Attackers weaponized these zero-days to create unauthorized administrator accounts, execute OS commands, and write malicious files to underlying servers. Organizations running these unpatched content management and media asset management platforms face imminent risk of full system compromise.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access & Authentication Bypass | Initial Access | Threat actors exploit a missing authentication flaw (CVE-2026-156441) in Quantum CatDV Server to create unauthorized administrator user accounts without credentials. | Quantum CatDV Server unauthorized account creation via API/Web interface. |
| Command Execution & File Writing | Execution and Persistence | Once authenticated, attackers abuse CatDV reporting functionality to write arbitrary files onto the underlying server, or leverage OS command injection in Movable Type's installation wizard (CVE-2026-125615). | mt-wizard.cgi, malicious reporting calls resulting in file creation on disk. |

### Main Payload Analysis
Attackers leverage application logic flaws and missing access controls to provision rogue administrative accounts. In Quantum CatDV, this authenticated access is subsequently leveraged via built-in reporting features to drop arbitrary files onto the underlying server filesystem. In Movable Type, unauthenticated requests to installation scripts or data APIs allow remote OS command execution and information disclosure.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Threat actors exploited unauthenticated vulnerabilities in Quantum CatDV and Movable Type to gain access. |
| Persistence | `T1098` | Account Manipulation | Attackers created unauthorized administrative user accounts within CatDV Server post-exploitation. |
| Execution | `T1059` | Command and Scripting Interpreter | Actors executed arbitrary operating system commands via Movable Type's mt-wizard.cgi script. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-125615 [CISA KEV (Due 2026-12-26) | EPSS 26.4% (P98)]`; `CVE-2026-139968 [EPSS 1.1% (P67)]`; `CVE-2026-144980 [CISA KEV (Due 2026-12-26) | EPSS 0.8% (P57)]`; `CVE-2026-150519 [EPSS 0.5% (P46)]`; `CVE-2026-154040 [EPSS 0.5% (P42)]`; `CVE-2026-156441 [CISA KEV (Due 2026-12-26) | EPSS 0.8% (P59)]`; `CVE-2026-156442 [CISA KEV (Due 2026-12-26) | EPSS 0.5% (P41)]`
- **Paths / Registry:** `mt-wizard.cgi`, `mt-data-api.cgi`, `mt.cgi`

### KQL Hunting Queries
**Hunt 1: Hunt for Movable Type Sensitive Script Access** (`Microsoft Defender XDR · DeviceFileEvents`) — Identify presence or execution attempts involving vulnerable Movable Type cgi scripts.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName in~ ("mt-wizard.cgi", "mt-data-api.cgi")
```
> **TP/FP Triage Note:** Benign positive if the application is legitimately installed; confirm whether the version is patched and verify access logs.

**Hunt 2: Vulnerability Management Hunt for Vulnerable CatDV and Movable Type Software** (`Microsoft Defender XDR · DeviceTvmSoftwareVulnerabilities`) — Identify endpoints reporting vulnerabilities associated with the targeted CVEs.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId in ("CVE-2026-156441", "CVE-2026-156442", "CVE-2026-125615", "CVE-2026-144980")
```
> **TP/FP Triage Note:** True positive indicates vulnerable software version present; prioritize immediate patching or taking the service offline.

### Actionable Mitigations
- Upgrade Quantum CatDV Server to version 10.8.1 or later immediately.
- Upgrade Six Apart Movable Type to versions 9.3.2/9.0.12/8.8.8 or later for CVE-2026-125615, and 9.3.3/9.0.13/8.8.9 or later for CVE-2026-144980.
- Temporarily delete mt-wizard.cgi from Movable Type servers if immediate patching is not possible.
- Disable the Movable Type Data API (mt-data-api.cgi) and restrict access to the Admin Panel (mt.cgi) to trusted IP addresses only.

**Sources:** CISA Advisories — https://www.cisa.gov/news-events/alerts/2026/12/23/cisa-adds-four-known-exploited-vulnerabilities-catalog | The Hacker News — https://thehackernews.com/2026/12/hackers-exploit-two-quantum-catdv-zero.html

---
## 2. [HIGH] Microsoft Warns of Unpatched SMB Signing Flaw Enabling Session Tampering
- **Action:** `PROACTIVE HUNT` | **Actor / Family:** Unknown / Public PoC | **Platforms:** Windows 11, Windows Server 2022, Windows Server 2025

Microsoft warned of an unpatched vulnerability in Windows 11 and Windows Server related to SMB signing using the AES-GMAC algorithm. Attackers capable of intercepting network traffic can exploit session-binding nonce reuse to forge valid signatures, bypassing SMB signing protections to read, alter, or delete files. Organizations must implement temporary workarounds such as enforcing SMB encryption or restricting TCP port 445.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Network Interception | Credential Access / Defense Evasion | An attacker with network visibility intercepts SMB sessions signed using the AES-GMAC algorithm. | TCP port 445 traffic interception |
| Session Binding and Nonce Reuse | Privilege Escalation / Exploitation | The flaw is triggered when a session is bound to an additional connection via SMB Multichannel, causing message IDs to reset while retaining the existing signing key, leading to nonce reuse. | SMB Multichannel connection binding |
| Session Tampering | Defense Evasion / Impact | The attacker recovers key material from the reused nonces to forge valid session signatures, allowing unauthorized file read, modification, or deletion. | Forged SMB session traffic |

### Main Payload Analysis
The vulnerability resides in the SMB 3.1.1 protocol implementation rather than a traditional malware payload. The cryptographic weakness stems from how AES-GMAC derives one-time nonces from message IDs during SMB Multichannel session binding. Reusing nonces with the same signing key allows interceptors to recover key material and spoof valid session signatures, bypassing mandatory SMB integrity checks entirely.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Defense Evasion | `T1557` | Adversary-in-the-Middle | An attacker intercepts SMB network traffic to manipulate session communications. |
| Credential Access | `T1550` | Use Alternate Authentication Material | An attacker leverages recovered key material to forge SMB session signatures. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-126983 [EPSS 1.1% (P68)]`

### KQL Hunting Queries
**Hunt 1: Hunt for SMB Multichannel Usage and Network Connections** (`MDE · DeviceNetworkEvents`) — Identify systems actively establishing SMB connections over TCP port 445 to prioritize mitigation scoping.
```kql
DeviceNetworkEvents
| where RemotePort == 445 and ActionType == "ConnectionSuccess"
| summarize ConnectionCount = count() by DeviceName, RemoteIP
| order by ConnectionCount desc
```
> **TP/FP Triage Note:** Benign positives include normal enterprise file-share traffic over port 445; confirm True Positives by checking for unauthorized remote systems or anomalous session binding activity.

### Actionable Mitigations
- Require SMB encryption across compatible shares to secure traffic against forgery.
- Remove AES-GMAC from the configured SMB signing algorithm order on non-RDMA systems to prevent nonce reuse.
- Disable SMB Multichannel if encryption or algorithm adjustments cannot be immediately applied, noting potential performance trade-offs.
- Restrict inbound and outbound SMB traffic on TCP port 445 to trusted network segments only.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/microsoft-warns-of-unpatched-smb-flaw.html

---
## 3. [HIGH] WA Sync Malware Targets SMBs in APAC to Steal WhatsApp Web Sessions and Browser Cookies
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** WA Sync / WA Extractor | **Platforms:** Windows, WhatsApp Web, WhatsApp Desktop

Small and medium businesses in the Asia-Pacific region are being targeted via WhatsApp business documents that drop rogue ManageEngine Endpoint Central agents. The campaign deploys custom tools like WA Extractor and WA Sync to steal active session tokens, browser cookies, and saved passwords without requiring password resets or QR scans. Compromised accounts are subsequently abused to propagate fake invoices and defraud connected contacts.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Victims receive a malicious business document via WhatsApp, which tricks them into launching the file and repeatedly prompting for administrator privileges via UAC. | WhatsApp direct message document lure |
| Execution and Persistence | Execution | Opening the lure installs a legitimate remote access software, ManageEngine Endpoint Central agent, which establishes communication with an attacker-controlled rogue server and maintains persistent access. | ManageEngine Endpoint Central agent installation |
| Collection and Exfiltration | Collection | Operators perform hands-on activity using WA Extractor or WA Sync to harvest WhatsApp Web session archives, browser cookies, and saved credentials, exfiltrating them to a remote web panel. | WA Extractor, WA Sync, WSBackup |
| Impact and Propagation | Impact | Stolen WhatsApp sessions are loaded directly into the operator's browser to hijack corporate accounts, which then send fraudulent invoices to the victim's contacts. | Restore-panel mode browser injection |

### Main Payload Analysis
The payloads consist of custom-built tools initially written in Go and later rewritten in C/Visual C++ (WA Extractor and WA Sync). WA Extractor quickly collects WhatsApp Web sessions and deletes itself, whereas WA Sync functions as a comprehensive collector that aggregates browser cookies, saved passwords, and session data. The newest builds integrate directly with operator restore-panels to immediately load hijacked sessions into the threat actor's browser, bypassing multi-factor authentication or QR code requirements.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1566.001` | Phishing: Phishing Attachment | Malicious business documents sent over WhatsApp trick users into executing malicious installations. |
| Defense Evasion | `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | Select variants employ UAC bypass techniques or prompt the user repeatedly for administrative rights. |
| Collection | `T1539` | Steal Web Session Cookie | WA Extractor and WA Sync target browsers to harvest active WhatsApp Web sessions and stored cookies. |
| Credential Access | `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | WA Sync extracts saved passwords and browser cookies from local profile stores. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: ManageEngine Agent Execution from Unusual Paths** (`MDE · DeviceProcessEvents`) — Detect unexpected installations or executions of ManageEngine Endpoint Central related to unauthorized server infrastructure.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "EndpointCentral_Agent.exe" or ProcessCommandLine has "ManageEngine"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Legitimate enterprise deployments of ManageEngine will match corporate management baselines; verify if the originating installer is authorized by IT.

**Hunt 2: Suspicious Browser Session and Cookie Access Artifacts** (`MDE · DeviceFileEvents`) — Hunt for file activity or access indicating custom stealers harvesting browser session storage or cookie databases.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where FolderPath has "Default\Network" and FileName in~ ("Cookies", "Web Data")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Browsers and legitimate password managers frequently access these files; cross-reference the initiating process against known browsers or unauthorized binaries.

### Actionable Mitigations
- Audit and restrict unauthorized remote management tools, specifically monitoring installations of ManageEngine Endpoint Central agents across endpoints.
- Implement strict controls preventing users from granting excessive administrator rights via UAC prompts, and monitor for UAC bypass attempts.
- Enforce hardware-bound session tokens or conditional access policies to mitigate the impact of stolen session cookie exfiltration.
- Educate staff against opening unsolicited business documents or invoices received through messaging platforms like WhatsApp Web.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/new-wa-sync-malware-steals-whatsapp-web.html

---
## 4. [HIGH] Supply Chain Script Compromises Expose DigiCert and Barnes & Noble Checkout Data
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Unknown Supply Chain Threat Actor | **Platforms:** Web, E-commerce Platforms, Third-Party JavaScript Libraries

Threat actors compromised third-party scripts utilized by prominent organizations, including DigiCert and Barnes & Noble, to inject malicious digital skimmer code. The injected script intercepts sensitive payment card information directly from checkout pages. This supply chain compromise poses severe risks of financial data theft and regulatory non-compliance for impacted enterprises.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Resource Development | Attackers compromised third-party JavaScript suppliers or vendor networks supplying external scripts to target websites. | Compromised third-party external JavaScript dependencies loaded on checkout pages. |
| Execution | Execution | Malicious script logic is executed within the context of the user's browser session when navigating the checkout page. | Injected malicious JavaScript code embedded within checkout workflows. |
| Collection & Exfiltration | Collection | The injected script captures payment card details entered by customers during checkout and transmits them to attacker-controlled infrastructure. | DOM element scraping routines targeting credit card forms and POST requests to external endpoints. |

### Main Payload Analysis
The main payload consists of malicious JavaScript code injected into trusted third-party scripts. Upon loading within the victim's browser during the checkout process, the script monitors input fields for payment details, captures credit card numbers, CVVs, and expiration dates, and exfiltrates the stolen data via outbound HTTP requests. The evasion relies on blending into legitimate third-party script loading behaviors, reducing visibility and detection by standard endpoint controls.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1195` | Supply Chain Compromise | Attackers compromised third-party scripts used by target organizations to inject malicious functionality into checkout pages. |
| Collection | `T1056.002` | Input Capture: GUI Input Capture | Injected JavaScript captured payment card data directly from checkout form fields. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: Hunt for Suspicious External Script Loading on Checkout Pages** (`Microsoft Sentinel · DnsEvents`) — Identify potential connections or DNS lookups to unauthorized external domains initiated during checkout workflows.
```kql
DnsEvents
| where TimeGenerated > ago(7d)
| where Name contains "checkout" or Name contains "payment"
| summarize count() by Name, Computer
```
> **TP/FP Triage Note:** Benign positives include legitimate third-party analytics, tracking, or tag managers. Confirm True Positive by reviewing the loaded script content for credit card scraping behaviors.

**Hunt 2: Audit Network Connections for Unauthorized External Exfiltration** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Detect browser processes initiating outbound network traffic to rare or untrusted external IPs during web transactions.
```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where InitiatingProcessFileName in ("chrome.exe", "msedge.exe", "firefox.exe") and ActionType == "ConnectionSuccess"
| summarize ConnectionCount=count() by RemoteIP, InitiatingProcessFileName, DeviceName
```
> **TP/FP Triage Note:** Benign positives include standard content delivery networks and advertising beacons. Confirm True Positive by verifying if the remote IP correlates with known malicious infrastructure or unexpected external data dumps.

### Actionable Mitigations
- Implement Subresource Integrity (SRI) on all external scripts loaded on checkout and payment pages to ensure scripts have not been tampered with.
- Deploy strict Content Security Policy (CSP) headers limiting script execution sources and restricting data exfiltration endpoints.
- Conduct regular security audits and third-party risk assessments of all external JavaScript vendors and supply chain partners.

**Sources:** BleepingComputer — https://www.bleepingcomputer.com/news/security/digicert-barnes-and-noble-sites-compromised-to-steal-credit-cards/

---
## 5. [HIGH] City of Omaha Confirms Ransomware Attack and Multi-State Cyber Incidents
- **Action:** `PROACTIVE HUNT` | **Actor / Family:** INC Ransom | **Platforms:** Windows, Government Infrastructure, Web Servers

The City of Omaha and Douglas County are facing a confirmed ransomware attack by the INC ransomware gang, which took down government internet, phone networks, and police department systems while exfiltrating resident data. Concurrently, over thirty states, including Kansas, Missouri, and Maryland, have reported cyber disruptions or declared emergencies impacting unemployment insurance and state web systems. Organizations must proactively hunt for indicators of initial access and lateral movement associated with these campaigns.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Threat actors leverage external-facing infrastructure or compromised credentials to gain initial access to municipal and state government networks. | Unauthorized activity on web servers and unemployment insurance systems. |
| Impact and Extortion | Impact | The INC ransomware group deploys encryption routines and steals sensitive data, subsequently threatening public leaks if ransom demands are unmet. | Encrypted files, network outages, ransom notes. |

### Main Payload Analysis
The INC ransomware payload executes file encryption routines while neutralizing defensive controls to inhibit recovery. Delivery mechanisms historically rely on compromised credentials, exploited perimeter services, or malicious artifacts dropped following initial persistence. Evasion is achieved through process masquerading and the termination of critical security services prior to widespread encryption.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Impact | `T1486` | Data Encrypted for Impact | INC ransomware encrypts local files and system resources to disrupt municipal operations. |
| Exfiltration | `T1567` | Exfiltration Over Web Service | Threat actors exfiltrate sensitive resident and municipal data prior to executing encryption. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: Hunt for Unusual External Connections on Web Servers** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Identify potential C2 or data exfiltration channels from public-facing municipal web servers.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess" and RemotePort in (443, 80, 8080)
| summarize ConnectionCount = count() by DeviceName, RemoteIP
| where ConnectionCount > 100
```
> **TP/FP Triage Note:** Benign positives include heavy legitimate web traffic or content delivery networks. Confirm True Positives by checking for anomalous external IPs or unusual data transfer volumes.

**Hunt 2: Hunt for Suspicious Process Execution on Servers** (`Microsoft Defender XDR · DeviceProcessEvents`) — Detect unexpected script execution or administrative tools launched from system service accounts.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "cmd.exe", "cscript.exe", "wscript.exe")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Benign positives include scheduled administrative scripts and patching tools. Confirm True Positives by reviewing encoded command lines or unexpected child processes.

### Actionable Mitigations
- Ensure multi-factor authentication (MFA) is strictly enforced across all remote access, virtual private networks (VPNs), and administrative accounts.
- Isolate legacy or vulnerable web servers and ensure all public-facing applications are patched against known exploits.
- Maintain immutable, offline backups of critical municipal data and test restoration procedures regularly.
- Monitor endpoint telemetry for unauthorized mass file modifications or unusual outbound data transfers.

**Sources:** The Record — https://therecord.media/omaha-cyberattack-ransomware-nebraska

---
## Appendix: Consolidated Master IOC & CVE Sweep
```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)
let TrackedCVEs = dynamic(["CVE-2026-125615", "CVE-2026-126983", "CVE-2026-139968", "CVE-2026-144980", "CVE-2026-150519", "CVE-2026-154040", "CVE-2026-156441", "CVE-2026-156442"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

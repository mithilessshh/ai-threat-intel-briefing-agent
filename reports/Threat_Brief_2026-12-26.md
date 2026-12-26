# Cyber Threat Intelligence & Hunting Briefing — 2026-12-26

> **Executive Overview:** This briefing covers critical recent threat intelligence regarding emerging agentic AI attacks, Linux privilege escalation vulnerabilities, and web-based financial skimming operations. Security teams should review the selected technical insights to bolster monitoring and defense strategies against active campaigns.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **HIGH** | `PROACTIVE HUNT` | Behind the Prompts: Analysis of Agentic Attacker Conversations and AOF Deployments | CyberStrikeAI / DeepSeek Harness | — |
| 2 | **HIGH** | `BLOCK IOCs & HUNT` | Verus-Ethereum Cross-Chain Incident and Signature Verification Weakness | Unknown Cross-Chain Attacker | — |
| 3 | **HIGH** | `EMERGENCY PATCH` | Google Discovers Year-Old Anacron Backdoor Affecting Linux Distributions | Anacron Backdoor | — |
| 4 | **HIGH** | `BLOCK IOCs & HUNT` | WebRTC Skimmer Compromises Supré Customer Credit Card Data | KghRtc (QuickFetch) / RTCGnaw (hybridWs) | — |
| 5 | **HIGH** | `BLOCK IOCs & HUNT` | Large-Scale WordPress Scanning Campaign Abuses University Firewall Infrastructure | Unknown (AI-assisted tooling) | CVE-2026-0740, CVE-2026-106125, CVE-2026-13001, CVE-2026-15748... |

---
## 1. [HIGH] Behind the Prompts: Analysis of Agentic Attacker Conversations and AOF Deployments
- **Action:** `PROACTIVE HUNT` | **Actor / Family:** CyberStrikeAI / DeepSeek Harness | **Platforms:** Linux, Web Applications, Cloud Infrastructure

Microsoft Threat Intelligence has uncovered exposed Agentic Offensive Framework (AOF) instances where human operators deploy AI agent teams to automate financial theft, privilege escalation, and reconnaissance. Analysis of these exposed sessions reveals high operational cost-efficiency, autonomous worker coordination, and frequent operational misalignments between attackers and their AI models.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Reconnaissance and Target Setup | Reconnaissance | Threat actors configure Agentic Offensive Frameworks (AOFs) such as CyberStrikeAI and DeepSeek Harness to map targets, test financial platforms, and build local simulation environments when encountering production blocks. | AOF configuration files and exposed attacker directories. |
| Privilege Escalation and Brute Force | Credential Access | Worker agents conduct automated credential brute-forcing against administrative panels and grey market platforms, dynamically halting tasks to avoid IP reputation damage with services like Cloudflare. | Automated brute-force routines and worker agent task logs. |
| Operational Execution | Impact | AI coordinator agents delegate sub-tasks to multiple worker agents to execute unauthorized fund transfers or data collection while strictly optimizing token consumption. | API calls utilizing low-cost flash models (e.g., DeepSeek V4.1 Flash). |

### Main Payload Analysis
The observed attacks leverage Agentic Offensive Frameworks that operate via high-frequency API calls to low-cost flash models, keeping inference expenses minimal while maximizing operational scale. The framework architecture relies on a central coordinator agent that provisions instructions across multiple worker agents, enforcing token-saving constraints and maintaining contextual memory to orchestrate multi-step attacks without continuous human intervention.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Credential Access | `T1110` | Brute Force | Worker agents execute automated brute-force attempts against target authentication endpoints. |
| Discovery | `T1082` | System Information Discovery | AI agents query target platforms and internal system metrics to evaluate administrative access levels and application balances. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: Hunt for Unusual Outbound API Connections to LLM Providers** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Identify endpoints or developer workstations establishing high-frequency outbound connections to external AI model APIs indicative of AOF orchestration.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| where RemoteUrl has_any ("api.deepseek.com", "dashscope.aliyuncs.com")
| summarize ConnectionCount = count() by DeviceName, RemoteUrl, bin(Timestamp, 1h)
```
> **TP/FP Triage Note:** Legitimate developer tooling or AI assistants may trigger this; confirm True Positive by inspecting the initiating process command line and user context for unauthorized automation scripts.

**Hunt 2: Hunt for Suspicious Automation Framework Artifacts** (`Microsoft Defender XDR · DeviceFileEvents`) — Detect the creation of configuration files or script directories related to exposed Agentic Offensive Frameworks on sensitive hosts.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileCreated"
| where FolderPath has_any ("/AOF/", "CyberStrikeAI", "DeepSeekHarness") or FileName has_any ("config.json", "agent_state.json")
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Software development projects may naturally contain similar naming conventions; verify True Positive by checking if the creating process is an unapproved Python or Node.js automation script.

### Actionable Mitigations
- Ensure exposed attacker-controlled servers, misconfigured cloud buckets, and open AOF directories are immediately identified and secured using external attack surface management tools.
- Enable automatic attack disruption in Microsoft Defender XDR to proactively disrupt agentic and AI-powered multi-stage intrusions.
- Monitor outbound API traffic for anomalous spikes in token-heavy or programmatic LLM interactions originating from non-developer assets.
- Implement rigorous approval controls and zero-trust policies for AI integration services and autonomous agent deployments across the environment.

**Sources:** Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/23/behind-the-prompts-what-agentic-attackers-own-conversations-reveal/

---
## 2. [HIGH] Verus-Ethereum Cross-Chain Incident and Signature Verification Weakness
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Unknown Cross-Chain Attacker | **Platforms:** Ethereum, Verus

The Verus-Ethereum cross-chain bridge suffered a multi-million dollar exploit due to semantic parser discrepancies and insufficient validation of transfer proof values. Attackers leveraged valid notary signatures where duplicate proof roots were interpreted differently by Verus and Ethereum implementations, allowing fabricated imports to drain bridge reserves.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Preparation and Data Injection | Defense Evasion | The attacker inserted malicious duplicate proof root entries into serialized Verus notarizations alongside legitimate earlier roots. | Serialized Verus notarization data with duplicate system ID proof roots. |
| Legitimate Export Seeding | Initial Access | The attacker initiated a small 0.01 VRSC cross-chain export to establish baseline structure and transaction references. | SHA-256: 5b5043febfd7f7c089e976d11d0f87a904881266bb96dd118b3d69b0e02aab52 |
| Relay to Destination | Execution | Malicious notarizations were relayed to Ethereum via transactions calling setLatestData(), causing the Solidity parser to overwrite the state root with the attacker's preferred value. | Ethereum state update transactions 0x8f21bd8f0fce72ac959caa93a9923d85f902dfc6eddac2785ac5bc49c3b28d8f and 0x51b1c8341da4092b7d1e0e4865f7b318de4e96245358b05b2bff2df50adaf0c9 |
| Fabricated Import and Payout | Impact | The attacker submitted a fabricated import adjusting fields in the CrossChainExport structure to drain bridge reserves without source-chain backing value. | Ethereum exploit transaction 0xa1f1e65c1cea4dba4ae439cd4dcdba6cc2dbda0ed1228e61f29ae9c9324eb099 |

### Main Payload Analysis
The exploit payload relies on parser ambiguity rather than memory corruption or traditional malware binaries. By supplying structured input with duplicate system IDs, the C++ Verus code retains the first entry in a map while the Solidity smart contract overwrites state with the last entry. This cryptographic and logical state mismatch results in the acceptance of unauthorized cross-chain token releases.

```text
proofRoots.insert(std::make_pair(oneRoot.systemID, oneRoot));

if (systemID == VERUS) {
    stateRoot = tempStateRoot;
}
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Defense Evasion | `T1565` | Data Manipulation | The attacker manipulated serialized notarization data to induce parser discrepancies between different blockchain implementations. |

### Indicators of Compromise (IOCs)
- **SHA-256:** `5b5043febfd7f7c089e976d11d0f87a904881266bb96dd118b3d69b0e02aab52`, `e26e270d33543520abf4948980edbe62adf85564e512f43cc6da0808ca4e09a6`

### KQL Hunting Queries
**Hunt 1: Hunt for Verus Export Hashes in Telemetry** (`Microsoft Sentinel · Syslog`) — Identify potential local processing or logging of known malicious Verus export hashes associated with the incident.
```kql
Syslog
| where TimeGenerated > ago(30d)
| where SyslogMessage has_any ("5b5043febfd7f7c089e976d11d0f87a904881266bb96dd118b3d69b0e02aab52", "e26e270d33543520abf4948980edbe62adf85564e512f43cc6da0808ca4e09a6")
```
> **TP/FP Triage Note:** False positives may occur if administrative tools or security analysts reference the IOC hashes in text; confirm True Positive by checking accompanying process execution context.

### Actionable Mitigations
- Apply bridge smart contract patches enforcing strict single-representation checks for system IDs and proof roots.
- Implement differential testing harnesses to compare parser behavior across all multi-chain components.
- Deploy rate limits and circuit breakers on bridge contracts to restrict unusually large reserve withdrawals.

**Sources:** Kaspersky Securelist — https://securelist.com/a-dfir-look-on-the-verus-ethereum-cross-chain-incident/122509/

---
## 3. [HIGH] Google Discovers Year-Old Anacron Backdoor Affecting Linux Distributions
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Anacron Backdoor | **Platforms:** Linux, Debian, Ubuntu, Kali Linux

Google security researchers uncovered a backdoor planted approximately one year ago within Debian's Anacron package distributions. The vulnerability allows threat actors with limited access to a compromised Linux host to elevate privileges to root. Immediate patching and integrity validation of package management systems are critical to mitigate system compromise.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Persistence and Privilege Escalation | Privilege Escalation | Threat actors leveraged a backdoored Anacron package present in repositories to achieve local privilege escalation to root. | /usr/sbin/anacron |

### Main Payload Analysis
The payload is embedded directly within compromised Linux package distributions of Anacron. Upon execution or routine scheduling, the backdoor leverages trust in system binaries and cron utilities to execute arbitrary commands. This design facilitates unauthorized local privilege escalation to root without requiring explicit interactive authentication exploits.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Privilege Escalation | `T1548` | Abuse Elevation Control Mechanism | The threat actor leveraged a backdoored Anacron package to escalate privileges to root. |
| Persistence | `T1053.003` | Scheduled Task/Job: Cron | The backdoor exploits the trusted execution context of the Anacron scheduler to maintain persistence and execute commands. |

### Indicators of Compromise (IOCs)
- **Paths / Registry:** `/usr/sbin/anacron`

### KQL Hunting Queries
**Hunt 1: Anacron Process Execution from Unusual Paths** (`MDE · DeviceProcessEvents`) — Detect unexpected execution paths or anomalous command lines associated with the anacron binary.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and (FileName =~ "anacron" and FolderPath !has "/usr/sbin/")
```
> **TP/FP Triage Note:** False positives may occur during custom package builds or administrative testing; verify the parent process and binary digital signature.

### Actionable Mitigations
- Apply vendor-supplied security updates for Debian, Ubuntu, and Kali Linux anacron packages immediately.
- Verify system package integrity using native package manager verification tools (e.g., dpkg -V anacron).
- Audit scheduled tasks and cron configurations for unauthorized entries or unexpected modifications.

**Sources:** BleepingComputer — https://www.bleepingcomputer.com/news/security/google-finds-year-old-anacron-backdoor-affecting-debian-ubuntu-kali-linux/

---
## 4. [HIGH] WebRTC Skimmer Compromises Supré Customer Credit Card Data
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** KghRtc (QuickFetch) / RTCGnaw (hybridWs) | **Platforms:** Web Browsers, E-commerce Platforms, Open-source CDNs, Third-party Widget Providers

Threat actors tracked as KghRtc and RTCGnaw have compromised multiple online retail, accessibility, and widget platforms—including Australian fashion retailer Supré—to deploy sophisticated Magecart-style web skimmers. The campaigns hijack legitimate third-party scripts and open-source content delivery networks to inject malicious loaders. These loaders leverage encrypted WebRTC data channels or WebSocket fallbacks to stealthily exfiltrate customer payment card and billing data while evading standard web server logs.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Supply Chain Compromise | Initial Access | Attackers compromised third-party scripts hosted by third-party vendors and open-source CDNs such as jsDelivr, accessibility widgets, and privacy consent banners. | Third-party scripts from vendors like Clarip, OneLink, NextBee, and UserWay. |
| Loader Execution | Execution | When a shopper reaches the checkout page, the injected script executes in the browser and initiates a loader mechanism. | Browser script execution on checkout pages. |
| WebRTC Session Negotiation | Command and Control | The loader negotiates a WebRTC session over HTTPS encrypted with AES-256-GCM, receives TURN relay credentials, and pulls the payload over the data channel. | WebRTC data channel session over AES-256-GCM. |
| Data Exfiltration | Exfiltration | Captured credit card numbers, expiration dates, security codes, and billing details are encrypted using RSA-1024 and sent back via the WebRTC data channel or via disguised image requests. | /media/cache/[date]/pixel.gif or WebRTC/WebSocket transport. |

### Main Payload Analysis
The web skimmer payload utilizes advanced evasion techniques by bypassing traditional HTTP-based web requests entirely. Upon user checkout execution, the loader negotiates an out-of-band WebRTC data channel session secured with AES-256-GCM encryption, pulling the actual card-stealing code in pieces. Stolen credit card and billing fields are encrypted with RSA-1024 before exfiltration, and fallback mechanisms use WebSockets terminating in the shop's own hostname to maintain persistence if WebRTC fails.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1195.002` | Supply Chain Compromise: Compromise Third-Party Software | Threat actors modified third-party scripts and widget integrations to distribute malicious loaders. |
| Collection | `T1056.001` | Input Capture: Keylogging | The skimmer captures keystrokes and form fields containing payment card details and billing data on checkout pages. |
| Exfiltration | `T1041` | Exfiltration Over C2 Channel | Stolen credit card information is exfiltrated via encrypted WebRTC data channels, WebSocket connections, or HTTP image requests. |

### Indicators of Compromise (IOCs)
- **Domains / URLs:** `battlefoam[.]com`, `com[.]au`, `thelane[.]com`, `westkiss[.]com`

### KQL Hunting Queries
**Hunt 1: Hunt for Anomalous External Connections from E-commerce Hosting** (`Microsoft Sentinel · DnsEvents`) — Identify potential DNS queries or C2 connections associated with compromised web domains or unauthorized external domains used by skimmer loaders.
```kql
DnsEvents
| where TimeGenerated > ago(7d)
| where Name has_any ("battlefoam.com", "westkiss.com", "thelane.com")
| project TimeGenerated, Computer, Name, IPAddresses
```
> **TP/FP Triage Note:** Benign positives may occur if customers or automated testing tools browse these retail domains; confirm True Positive by correlating DNS requests with unauthorized outbound WebRTC or WebSocket sessions from client endpoints.

**Hunt 2: Detect Unusual Outbound Web Traffic Patterns for Skimmer Artifacts** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Hunt for endpoint network connections targeting suspicious image exfiltration paths or unusual ports associated with data channels.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl has "pixel.gif"
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Benign positives can occur from legitimate marketing pixels or website analytics; verify True Positive by inspecting the triggering process and confirming parameters matching credit card exfiltration.

### Actionable Mitigations
- Audit and restrict third-party scripts, accessibility widgets, and open-source CDN dependencies loaded on e-commerce checkout pages using strict Content Security Policy (CSP) headers.
- Implement Subresource Integrity (SRI) hashes for all externally hosted JavaScript libraries to prevent unauthorized script tampering.
- Monitor web application firewalls (WAF) and content delivery networks for anomalous outbound requests or unusual WebRTC/WebSocket connection initiations originating from browser sessions.
- Conduct rigorous integrity checks and supply chain security audits of all integrated third-party tags, marketing pixels, and analytics containers.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/webrtc-skimmer-may-have-stolen-32000.html

---
## 5. [HIGH] Large-Scale WordPress Scanning Campaign Abuses University Firewall Infrastructure
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Unknown (AI-assisted tooling) | **Platforms:** WordPress, FreeBSD (OPNsense), Linux

A threat actor abused an Indonesian university's OPNsense firewall as attack infrastructure to scan over 351,000 WordPress sites for vulnerable plugins. The campaign exploited multiple file upload vulnerabilities to deploy Alfa Team web shells for persistent remote access. Compromised site details were exfiltrated via Telegram, demonstrating an automated, AI-assisted operation.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Reconnaissance and Scanning | Reconnaissance | The operator used compiled scanners and Python scripts hosted on the compromised OPNsense firewall to scan hundreds of thousands of WordPress websites for vulnerable plugins. | 103.69.197[.]43, 103.69.197[.]44, Python scripts, compiled scanners |
| Exploitation | Initial Access | Unauthenticated HTTP requests were sent to public plugin endpoints to exploit file upload vulnerabilities in popular WordPress plugins such as Contact Form 7 and Forminator. | CVE-2026-0740, CVE-2026-5718, CVE-2026-15748, CVE-2026-18351 |
| Installation and Persistence | Persistence | The operator uploaded the Alfa Team web shell and configured custom .htaccess files to re-enable PHP execution within upload directories, creating backup copies in locations like /wp-content/ to survive plugin cleanups. | Alfa Team web shell, .htaccess file creation |
| Exfiltration | Exfiltration | Details regarding successfully compromised WordPress websites were automatically transmitted back to the operator via Telegram. | Telegram API callbacks |

### Main Payload Analysis
The primary payload consists of the Alfa Team web shell, deployed to grant persistent remote control over compromised WordPress installations. To maintain access despite automated cleanups by security plugins, the attacker re-uploads the web shell and places duplicate copies in directories like /wp-content/. Additionally, custom .htaccess files are deployed to force PHP execution within media upload folders.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | The threat actor exploited vulnerabilities in public WordPress plugins to gain initial access. |
| Persistence | `T1505.003` | Server Software Component: Web Shell | The operator deployed the Alfa Team web shell on compromised WordPress servers for persistent access. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-0740 [EPSS 64.0% (P99)]`; `CVE-2026-106125 [EPSS 2.1% (P83)]`; `CVE-2026-13001 [EPSS 3.8% (P91)]`; `CVE-2026-15748 [EPSS 6.1% (P94)]`; `CVE-2026-18351 [EPSS 3.7% (P90)]`; `CVE-2026-32475 [EPSS 40.8% (P99)]`; `CVE-2026-5718 [EPSS 5.3% (P93)]`; `CVE-2026-75604 [EPSS 30.5% (P98)]`; `CVE-2026-81780 [EPSS 0.4% (P39)]`; `CVE-2026-87902 [CISA KEV (Due 2026-09-28) | EPSS 95.8% (P100)]`
- **IPs:** `103[.]69[.]197[.]43`, `103[.]69[.]197[.]44`
- **Paths / Registry:** `/wp-content/`, `.htaccess`

### KQL Hunting Queries
**Hunt 1: Hunt for Inbound Connections from Known Campaign IPs** (`Microsoft Sentinel · Syslog`) — Identify network traffic or firewall logs originating from the infrastructure used in the WordPress scanning campaign.
```kql
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has_any ('103.69.197.43', '103.69.197.44')
```
> **TP/FP Triage Note:** Benign positives may occur if the IPs were previously reassigned or used for authorized security research; confirm malicious intent by checking for accompanying web application exploit payloads.

### Actionable Mitigations
- Block inbound connections and scanning traffic originating from IP addresses 103.69.197[.]43 and 103.69.197[.]44.
- Audit WordPress installations and immediately update vulnerable plugins including Contact Form 7 file upload extensions, Forminator, and Elementor forms to their latest patched versions.
- Monitor web server directories for unauthorized .htaccess modifications or newly dropped PHP files within media and upload folders.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/attacker-abuses-universitys-firewall-in.html

---
## Appendix: Consolidated Master IOC & CVE Sweep
```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)
let MaliciousSHA256 = dynamic(["5b5043febfd7f7c089e976d11d0f87a904881266bb96dd118b3d69b0e02aab52", "e26e270d33543520abf4948980edbe62adf85564e512f43cc6da0808ca4e09a6"]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 in~ (MaliciousSHA256)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, InitiatingProcessCommandLine;

let MaliciousIPs = dynamic(["103.69.197.43", "103.69.197.44"]);
let MaliciousDomains = dynamic(["battlefoam.com", "com.au", "thelane.com", "westkiss.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2026-0740", "CVE-2026-106125", "CVE-2026-13001", "CVE-2026-15748", "CVE-2026-18351", "CVE-2026-32475", "CVE-2026-5718", "CVE-2026-75604", "CVE-2026-81780", "CVE-2026-87902"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

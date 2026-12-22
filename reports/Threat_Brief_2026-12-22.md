# Cyber Threat Intelligence & Hunting Briefing — 2026-12-22

> **Executive Overview:** This briefing highlights high-impact cyber threats, focusing on agentic offensive frameworks and critical software vulnerabilities. SOC and EDR teams should prioritize monitoring for automated credential abuse and applying immediate vendor patches.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **CRITICAL** | `BLOCK IOCs & HUNT` | ARTEX and CyberStrikeAI Agentic Offensive Frameworks Threat Briefing | ARTEX / CyberStrikeAI (AOF) | — |
| 2 | **HIGH** | `EMERGENCY PATCH` | Apple Patches iPhone MobileBackup Zero-Day Vulnerability Exploited in Targeted Attacks | Unknown / Mercenary Spyware Suspected | CVE-2026-114015, CVE-2026-145443, CVE-2026-145459 |
| 3 | **CRITICAL** | `BLOCK IOCs & HUNT` | Storm-3429 AI-Assisted Ivanti and Cloud ITSM Credential Abuse | Storm-3429 | CVE-2026-126124 |
| 4 | **HIGH** | `BLOCK IOCs & HUNT` | ClickDimensions App Secrets Abuse and Platform Offline Status | Unknown Threat Actor | — |
| 5 | **CRITICAL** | `EMERGENCY PATCH` | Max-Severity Vulnerabilities Patched in Apache Traffic Server | Unknown | CVE-2026-150534, CVE-2026-150536, CVE-2026-150543, CVE-2026-150577... |

---
## 1. [CRITICAL] ARTEX and CyberStrikeAI Agentic Offensive Frameworks Threat Briefing
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** ARTEX / CyberStrikeAI (AOF) | **Platforms:** Linux, Windows, ASP.NET, IIS, PHP Applications, Kubernetes, Active Directory

State-sponsored and criminal threat actors are leveraging agentic offensive frameworks (AOFs) such as ARTEX and CyberStrikeAI to automate vulnerability discovery, parallel exploitation, credential harvesting, and web shell deployment at machine speed. These frameworks exploit unpatched web applications and exposed administrative interfaces to execute multi-stage intrusion workflows rapidly across enterprise environments. Security operations must immediately reduce perimeter exposure, secure secrets, and hunt for behavioral patterns of AI-driven automation.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Reconnaissance & Initial Access | Initial Access | Threat actors use AOFs to discover internet-facing systems, probe ASP.NET, IIS, or custom PHP applications, and exploit web vulnerabilities for initial access. | Automated probing scripts, sequential naming conventions (probe1, probe2), malformed HTTP requests with high 4xx/5xx error rates. |
| Credential Access & Discovery | Credential Access | Compromised environments are rapidly queried to examine application configuration files, recover database credentials, and collect cloud or AI service keys. | n8n credential exports, extraction of API keys, Anthropic/OpenAI/GitHub token harvesting. |
| Lateral Movement & Expansion | Lateral Movement | Within minutes of initial access, operators upload web shells to peer servers and establish internal communication relays when direct connections fail. | PHP web shells uploaded to peer servers, internal proxy and relay configurations. |

### Main Payload Analysis
Agentic offensive frameworks coordinate multi-stage, autonomous or semi-autonomous tasks via Model Context Protocol (MCP) and backend LLM providers (e.g., Google Gemma via OpenAI-compatible endpoints). Payloads consist of rapidly generated, short-lived scripts and Base64-encoded commands that pivot between targets, test credentials, and evade static signatures through dynamic adaptation.

```text
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=gemma-4-31b-it
ARTEX_LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
OPENAI_API_KEY=<Gemini key>
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Attackers use agentic frameworks to rapidly find and exploit vulnerabilities in web applications and IIS/ASP.NET deployments. |
| Credential Access | `T1552` | Unsecured Credentials | Frameworks automatically extract database passwords, API keys, and configuration tokens from compromised hosts. |
| Command and Control | `T1090` | Proxy | Compromised servers are configured as internal relays to route communications when direct outbound connections fail. |

### Indicators of Compromise (IOCs)
- **Domains / URLs:** `hxxps://generativelanguage[.]googleapis[.]com`

### KQL Hunting Queries
**Hunt 1: Rapid Web Shell Deployment or Script Generation** (`MDE · DeviceProcessEvents`) — Detect rapid execution of encoded or short-lived helper scripts indicative of automated AOF activity.
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_any ("base64", "-enc", "eval(")
| summarize ScriptCount=count() by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)
| where ScriptCount > 5
```
> **TP/FP Triage Note:** Legitimate administrative deployment tools or CI/CD runners may generate multiple script executions; verify administrative intent and script contents to confirm true positives.

**Hunt 2: Unusual Internal Relaying and Network Spikes** (`MDE · DeviceNetworkEvents`) — Identify compromised hosts routing traffic through internal peer servers as communication relays.
```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where ActionType == "ConnectionSuccess"
| summarize ConnectionCount=count(), UniquePorts=dcount(RemotePort) by DeviceName, RemoteIP, bin(Timestamp, 10m)
| where ConnectionCount > 50 and UniquePorts > 5
```
> **TP/FP Triage Note:** Scanners, network monitors, or heavy application traffic can trigger this hunt; cross-reference with process ownership and external threat intelligence.

### Actionable Mitigations
- Deploy web application firewalls (WAF) in blocking mode and keep perimeter web apps patched against known command execution and authentication flaws.
- Eliminate hardcoded secrets and API keys from configuration files, replacing them with managed identities or short-lived workload credentials stored in secure vaults.
- Enable Microsoft Defender's built-in attack disruption capabilities to automatically contain active multi-stage intrusions at machine speed.
- Enforce phishing-resistant multi-factor authentication (MFA) across all administrative portals and restrict outbound traffic from sensitive workloads.

**Sources:** Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/21/meeting-the-pace-of-ai-powered-attacks-new-agentic-defenses-against-artex/ | Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/ | Palo Alto Unit 42 — https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/ | Rapid7 — https://www.rapid7.com/blog/post/inside-an-artex-operator-workflow-how-automation-scales-credential-theft-and-follow-on-access | BleepingComputer — https://www.bleepingcomputer.com/news/security/ai-powered-artex-attacks-target-us-chipmakers-federal-agencies/

---
## 2. [HIGH] Apple Patches iPhone MobileBackup Zero-Day Vulnerability Exploited in Targeted Attacks
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Mercenary Spyware Suspected | **Platforms:** iOS, iPadOS, macOS, Safari

Apple has patched three vulnerabilities, including an actively exploited zero-day in MobileBackup (CVE-2026-145459) leveraged in highly sophisticated targeted attacks against specific individuals. The flaw allows arbitrary code execution via maliciously crafted SQLite databases, while additional patches address a WebKit IP leak and a boringssl certificate validation issue. Immediate patching is critical to prevent mercenary spyware deployment and network traffic interception.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Exploitation | Initial Access / Execution | Attackers exploit the MobileBackup zero-day vulnerability by delivering a maliciously crafted SQLite database designed to trigger arbitrary code execution during processing. | Maliciously crafted SQLite database processed by MobileBackup |
| Information Disclosure | Discovery | A WebKit vulnerability is leveraged by malicious websites to determine a user's true IP address even when iCloud Private Relay is enabled. | WebKit-based web requests targeting CVE-2026-145443 |

### Main Payload Analysis
The primary payload delivery mechanism involves processing malicious SQLite databases via the vulnerable MobileBackup component on iOS. This flaw enables arbitrary code execution on targeted devices, circumventing standard controls during backup processing routines. The attacks are highly targeted against specific individuals, closely mirroring known mercenary spyware deployment patterns.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1203` | Exploitation for Client Execution | Attackers exploit a MobileBackup flaw via maliciously crafted SQLite databases to achieve arbitrary code execution. |
| Discovery | `T1046` | Network Service Discovery | A WebKit vulnerability is used to determine user IP addresses despite Private Relay protection. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-114015`; `CVE-2026-145443`; `CVE-2026-145459`

### KQL Hunting Queries
**Hunt 1: Vulnerable Software Inventory - MobileBackup and WebKit Flaws** (`Microsoft Defender XDR · DeviceTvmSoftwareVulnerabilities`) — Identify endpoints and devices running software versions vulnerable to CVE-2026-145459, CVE-2026-145443, or CVE-2026-114015.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId in ("CVE-2026-145459", "CVE-2026-145443", "CVE-2026-114015")
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** False positives include devices that have pending reboots after patching; verify actual file and OS versions directly on the device to confirm true vulnerability status.

### Actionable Mitigations
- Apply iOS and iPadOS updates to version 27.3.1 or later to mitigate CVE-2026-145459 and CVE-2026-145443.
- Update macOS and Safari to version 27.3.1 to address underlying WebKit and boringssl components.
- Restrict untrusted file processing and monitor mobile backup routines for anomalous data inputs.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html

---
## 3. [CRITICAL] Storm-3429 AI-Assisted Ivanti and Cloud ITSM Credential Abuse
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Storm-3429 | **Platforms:** Ivanti Cloud ITSM, Microsoft Entra ID, Microsoft 365, Microsoft Graph

Threat actor Storm-3429 leverages an AI-assisted agentic offensive framework (AOF) named ARTEX to automate credential harvesting from Ivanti's cloud-hosted IT Service Management platform. The harvested integration credentials and API keys are subsequently used to authenticate directly into enterprise Microsoft 365 environments, enabling unauthorized mailbox searches, directory enumeration, and data exfiltration without requiring interactive user sign-ins or multi-factor authentication.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Reconnaissance and Automation | Reconnaissance | The threat actor utilizes AI-driven tools (ARTEX) to rapidly identify exposed application configurations, API keys, and service integrations within compromised cloud databases. | ARTEX AI-assisted offensive framework operations. |
| Credential Access and Harvesting | Credential Access | Attackers extract stored service-account credentials, client secrets, and OAuth tokens associated with third-party integrations connected to Ivanti ITSM. | Harvested credentials across 30 supported integration types including Microsoft Entra ID client secrets, Exchange OAuth tokens, and API keys. |
| Initial Access and Persistence via Stolen Tokens | Initial Access | Actors use the stolen application credentials to authenticate directly as enterprise integrations, bypassing multi-factor authentication prompts. | Automated API authentication requests originating from Hong Kong, Singapore, and Tencent-backed IP ranges. |
| Discovery and Collection | Collection | Once authenticated via Microsoft Entra applications, attackers issue Microsoft Graph API queries to conduct reconnaissance, search mailboxes, and harvest directory information. | Microsoft Graph API requests targeting Mail.ReadWrite, Mail.Send, User.Read.All, and Directory.Read.All permissions. |

### Main Payload Analysis
The campaign does not rely on traditional executable malware payloads or host-based exploits. Instead, it employs an AI-driven agentic offensive framework (AOF) that automates the mapping of exposed integration secrets to cloud services. By targeting stored application secrets and service principals, the actors achieve valid authentication states that mimic legitimate administrative workflows, effectively evading standard host-based endpoint detections and user-behavior analytics.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Credential Access | `T1528` | Steal Application Access Token | Storm-3429 harvested application client secrets and OAuth credentials stored within Ivanti Cloud ITSM integrations. |
| Initial Access | `T1078.004` | Valid Accounts: Cloud Accounts | Actors used stolen application integration secrets to authenticate directly into enterprise Microsoft 365 environments. |
| Discovery | `T1087.004` | Account Discovery: Cloud Account | Attackers issued Microsoft Graph API requests to enumerate directory information and user objects. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-126124 [EPSS 3.9% (P91)]`
- **IPs:** `101[.]32[.]202[.]214`, `101[.]32[.]207[.]229`, `101[.]32[.]72[.]225`, `101[.]32[.]76[.]2`, `119[.]28[.]10[.]96`, `124[.]156[.]107[.]54`, `129[.]226[.]67[.]248`, `150[.]109[.]104[.]46`, `43[.]129[.]162[.]44`, `43[.]132[.]115[.]221`, `43[.]132[.]131[.]52`, `43[.]132[.]192[.]10`, `43[.]132[.]193[.]105`, `43[.]132[.]198[.]185`, `43[.]135[.]15[.]21`, `43[.]135[.]19[.]148`, `43[.]135[.]41[.]35`, `43[.]135[.]87[.]132`, `43[.]154[.]207[.]124`, `43[.]159[.]193[.]195`, `43[.]162[.]132[.]81`, `43[.]162[.]133[.]89`, `43[.]162[.]217[.]241`

### KQL Hunting Queries
**Hunt 1: Hunt for Suspicious IP Sign-ins from Threat Actor Infrastructure** (`Microsoft Sentinel · SigninLogs`) — Detect successful or failed application sign-ins originating from known Storm-3429 IP addresses.
```kql
SigninLogs
| where TimeGenerated >= ago(7d)
| where IPAddress in ("43.129.162.44", "43.132.115.221", "43.132.131.52", "43.132.192.10", "43.132.193.105", "43.132.198.185", "43.135.15.21", "43.135.19.148", "43.135.41.35", "43.135.87.132", "43.154.207.124", "43.159.193.195", "43.162.132.81", "43.162.133.89", "43.162.217.241", "101.32.72.225", "101.32.76.2", "101.32.202.214", "101.32.207.229", "119.28.10.96", "124.156.107.54", "129.226.67.248", "150.109.104.46")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, UserAgent
```
> **TP/FP Triage Note:** FP can occur if corporate VPNs or proxies route traffic through matching hosting provider ranges; verify if the UserPrincipalName corresponds to an active service integration and check for subsequent anomalous Graph API calls.

**Hunt 2: Hunt for Unauthorized Application Credential Additions or Modifications** (`Microsoft Sentinel · AuditLogs`) — Identify potential persistence mechanisms involving the addition of new credentials or secrets to enterprise applications.
```kql
AuditLogs
| where TimeGenerated >= ago(7d)
| where OperationName has "Certificates and secrets"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
```
> **TP/FP Triage Note:** FP may occur during scheduled administrative rotations of application secrets; confirm legitimacy by cross-referencing change management tickets and verifying the identity in 'InitiatedBy'.

### Actionable Mitigations
- Immediately rotate all integration credentials, application client secrets, and API keys shared with cloud ITSM platforms, prioritizing email and identity systems.
- Review service principal sign-in logs for anomalous activity, specifically looking for traffic originating from unapproved regional IP ranges or known threat actor infrastructure.
- Geofence high-risk regions (such as Hong Kong, Singapore, and specific Tencent hosting ranges) from accessing sensitive application integrations where appropriate.
- Audit application permissions in Entra ID to ensure service principals adhere to the principle of least privilege (e.g., restricting excessive permissions like Mail.ReadWrite or Directory.Read.All).

**Sources:** The Hacker News — https://thehackernews.com/2026/12/microsoft-links-ivanti-credential-abuse.html | The Hacker News — https://thehackernews.com/2026/12/ivanti-takes-cloud-itsm-offline-after.html

---
## 4. [HIGH] ClickDimensions App Secrets Abuse and Platform Offline Status
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Unknown Threat Actor | **Platforms:** Microsoft 365, Google Workspace, Microsoft Entra ID

Threat actors are actively abusing compromised customer application secrets for the ClickDimensions marketing automation platform across at least 18 tenants. Attackers use stolen secrets to authenticate as Service Principals, acquiring tokens for Microsoft Graph, Dataverse, and Azure Resource Manager to maintain persistent unauthorized access. The campaign has prompted ClickDimensions to take its platform completely offline while security teams remediate the exposure.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Attackers leverage previously acquired or compromised application secrets (passwords) associated with the ClickDimensions application registration in Microsoft Entra ID or Google Workspace. | Compromised application secrets / passwords |
| Authentication and Token Acquisition | Credential Access | Threat actors use the stolen secrets to authenticate as the application's Service Principal, requesting and obtaining authentication tokens via automated scripting frameworks. | User-Agent: Python-urllib/3.12, python-requests/2.34.2 |
| API Reconnaissance and Abuse | Discovery | Attackers leverage acquired tokens to interact with high-value cloud APIs including Microsoft Graph, Dataverse, and Azure Resource Manager across impacted tenants. | Microsoft Graph API, Azure Resource Manager API, Dataverse API |
| Persistence Establishment | Persistence | In at least one compromised tenant, the attacker compromised the app owner's password-only identity and added six new malicious secrets across three applications. | Additional application credentials / secrets added to Service Principals |

### Main Payload Analysis
The threat activity relies entirely on valid application secrets rather than traditional binary payloads, interacting directly with cloud APIs via Python-based automation. Authentication requests frequently exhibit automated User-Agent strings such as Python-urllib/3.12 and python-requests/2.34.2. By hijacking the service principal and manipulating app owner identities, the actor secures persistent cloud resource access without leaving conventional host-based indicators.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Credential Access | `T1528` | Steal Application Access Token | Attackers use compromised application secrets to authenticate as Service Principals and acquire tokens for Microsoft Graph and Azure Resource Manager. |
| Persistence | `T1098.001` | Account Manipulation: Additional Cloud Credentials | The threat actor added six new application secrets across three apps within a compromised tenant. |

### Indicators of Compromise (IOCs)
- **IPs:** `149[.]126[.]93[.]0`, `154[.]64[.]155[.]0`, `38[.]179[.]74[.]0`

### KQL Hunting Queries
**Hunt 1: Hunt for Suspicious Entra ID App Sign-ins by Python User-Agents** (`Microsoft Sentinel · SigninLogs`) — Identify programmatic access to cloud applications using Python-based request libraries matching observed attacker telemetry.
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where UserAgent has_any ("Python-urllib", "python-requests")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, UserAgent, ResultType
```
> **TP/FP Triage Note:** Benign administrative scripts or automation tools often use Python-requests; confirm True Positive by cross-referencing the AppDisplayName with ClickDimensions and validating if the IPAddress belongs to an unrecognized external source.

**Hunt 2: Audit New Application Secret Additions in Entra ID** (`Microsoft Sentinel · AuditLogs`) — Detect potential attacker persistence through the addition of new credentials or secrets to applications.
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "Certificates and secrets"
| where Result == "success"
| project TimeGenerated, InitiatedBy, OperationName, TargetResources, Result
```
> **TP/FP Triage Note:** Legitimate administrators frequently rotate secrets; confirm True Positive by investigating the initiating identity and verifying whether unauthorized personnel or anomalous IP addresses performed the change.

### Actionable Mitigations
- Remove the client secret associated with the ClickDimensions application registration in Microsoft Entra ID immediately.
- For on-premises installations, rotate the service account password associated with the Click application.
- Enforce multi-factor authentication (MFA) across all app owner accounts and review sign-in activity for unauthorized permissions or credentials.
- Block traffic and monitor network telemetry associated with suspicious IP ranges 38[.]179[.]74[.]0/24, 149[.]126[.]93[.]0/24, and 154[.]64[.]155[.]0/24.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/clickdimensions-takes-platform-offline.html

---
## 5. [CRITICAL] Max-Severity Vulnerabilities Patched in Apache Traffic Server
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown | **Platforms:** Apache Traffic Server 9.0.0 to 9.2.16, Apache Traffic Server 10.0.0 to 10.1.5, Apache Traffic Server 10.2.0 to 10.2.1

Apache Traffic Server updates resolve 39 vulnerabilities, including multiple max-severity CVSS 10 and high-severity flaws allowing unauthorized access, request smuggling, and buffer overflows. Attackers can exploit these flaws to bypass access controls or smuggle malicious requests through caching proxy infrastructure. Organizations must upgrade immediately to patched versions 9.2.17 or 10.2.2.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Attackers target edge caching proxies running vulnerable Apache Traffic Server versions by crafting specific malformed HTTP requests containing multiple Transfer-Encoding headers or header name hash collisions. | HTTP requests with duplicate Transfer-Encoding: chunked headers |
| Execution / Exploit | Execution | Exploitation of request smuggling flaws causes ATS to misparse request bodies as subsequent requests on the same connection, or allows unauthorized access due to skipped IP-based remap ACL rules. | CVE-2026-150543, CVE-2026-150577, CVE-2026-150536 |

### Main Payload Analysis
The reported vulnerabilities involve request parsing logic flaws, buffer overflows in experimental plugins, and access control bypasses rather than a traditional persistent malware payload. Request smuggling vectors rely on manipulating HTTP header fields like Transfer-Encoding or exploiting FNV-1a hash and length collisions to slip malicious payloads past proxy boundaries. Memory corruption issues such as buffer overflows in the stek_share plugin could potentially allow arbitrary code execution in vulnerable configurations.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Attackers exploit maximum-severity vulnerabilities including request smuggling and access control bypasses in Apache Traffic Server. |
| Defense Evasion | `T1557` | Adversary-in-the-Middle | Request smuggling vulnerabilities allow manipulation of HTTP request parsing to bypass proxy boundaries and access control rules. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-150534 [EPSS 0.9% (P63)]`; `CVE-2026-150536 [EPSS 0.7% (P53)]`; `CVE-2026-150543 [EPSS 0.8% (P58)]`; `CVE-2026-150577 [EPSS 0.7% (P56)]`; `CVE-2026-150582 [EPSS 0.7% (P56)]`

### KQL Hunting Queries
**Hunt 1: Apache Traffic Server Vulnerable Software Inventory** (`Microsoft Defender for Endpoint · DeviceTvmSoftwareVulnerabilities`) — Identify endpoints or servers running vulnerable versions of Apache Traffic Server associated with the patch advisory.
```kql
DeviceTvmSoftwareVulnerabilities
| where SoftwareName has "Traffic Server"
| where CveId in ("CVE-2026-150543", "CVE-2026-150577", "CVE-2026-150536", "CVE-2026-150534", "CVE-2026-150582")
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** Benign positives include unpatched assets undergoing scheduled maintenance; confirm remediation status and ensure servers are updated immediately.

### Actionable Mitigations
- Upgrade Apache Traffic Server versions 9.x to version 9.2.17.
- Upgrade Apache Traffic Server versions 10.x to version 10.2.2.
- Review proxy configuration settings to ensure IP-based remap ACL rules and plugin client addresses are properly enforced.
- Monitor edge proxy logs for anomalous request patterns indicative of HTTP request smuggling attempts.

**Sources:** SecurityWeek — https://www.securityweek.com/max-severity-vulnerabilities-patched-in-apache-traffic-server/

---
## Appendix: Consolidated Master IOC & CVE Sweep
```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)
let MaliciousIPs = dynamic(["101.32.202.214", "101.32.207.229", "101.32.72.225", "101.32.76.2", "119.28.10.96", "124.156.107.54", "129.226.67.248", "149.126.93.0", "150.109.104.46", "154.64.155.0", "38.179.74.0", "43.129.162.44", "43.132.115.221", "43.132.131.52", "43.132.192.10", "43.132.193.105", "43.132.198.185", "43.135.15.21", "43.135.19.148", "43.135.41.35", "43.135.87.132", "43.154.207.124", "43.159.193.195", "43.162.132.81", "43.162.133.89", "43.162.217.241"]);
let MaliciousDomains = dynamic(["generativelanguage.googleapis.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2026-114015", "CVE-2026-126124", "CVE-2026-145443", "CVE-2026-145459", "CVE-2026-150534", "CVE-2026-150536", "CVE-2026-150543", "CVE-2026-150577", "CVE-2026-150582"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

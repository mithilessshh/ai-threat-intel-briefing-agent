# Cyber Threat Intelligence & Hunting Briefing — 2026-12-21

> **Executive Overview:** This briefing highlights critical active threats, including identity-centric extortion operations exploiting cloud environments, newly discovered Linux backdoor variants, and actively exploited vulnerabilities in enterprise applications. SOC and EDR teams should immediately prioritize patching critical flaws and auditing cloud identity management.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **HIGH** | `BLOCK IOCs & HUNT` | Com's Identity-Centric Extortion and Cloud Lateral Movement Operations | The Com (CL-CRI-1116 / BlackFile / UNC6671) | — |
| 2 | **HIGH** | `BLOCK IOCs & HUNT` | New Rekoobe Linux Backdoor Variant Discovered | Rekoobe | — |
| 3 | **CRITICAL** | `EMERGENCY PATCH` | CrowdStrike & Metasploit Coverage for NemesIIS (CVE-2026-142748) | NemesIIS / CVE-2026-142748 Exploit Modules | CVE-2010-0738, CVE-2025-57231, CVE-2026-123890, CVE-2026-142748... |
| 4 | **CRITICAL** | `EMERGENCY PATCH` | Critical Keycloak Authentication Bypass Vulnerability Exploited | Unknown | — |
| 5 | **CRITICAL** | `EMERGENCY PATCH` | Mitel Details Eight Exploited MiCollab and MiVB SVI Vulnerabilities Added to CISA KEV | Unknown / Active Threat Actors | CVE-2026-146857, CVE-2026-146859, CVE-2026-146868, CVE-2026-146879... |

---
## 1. [HIGH] Com's Identity-Centric Extortion and Cloud Lateral Movement Operations
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** The Com (CL-CRI-1116 / BlackFile / UNC6671) | **Platforms:** Active Directory, Microsoft 365, Azure / Cloud Tenants, Windows Workstations

Extortion clusters linked to The Com are actively hijacking enterprise identities, OAuth tokens, and browser sessions to execute cross-environment lateral movement. Attackers pivot from on-premises Active Directory into Microsoft 365 cloud tenants to manipulate roles, register rogue MFA devices, and exfiltrate sensitive data for multimillion-dollar extortion demands. Organizations across financial services, healthcare, and high-tech sectors face high financial and reputational risks due to these extortion-only data heists.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Attackers deploy passkey-themed phishing lures and Adversary-in-the-Middle (AiTM) proxies to harvest credentials, OAuth tokens, and active session cookies. | AiTM proxy servers, OAuth token theft |
| Privilege Escalation | Privilege Escalation | Attackers forge Kerberos Silver Tickets with injected administrative SIDs to escalate privileges on compromised contractor workstations. | Kerberos TGS ticket forgery, Privilege Attribute Certificate (PAC) modification |
| Lateral Movement | Lateral Movement | Attackers execute Overpass-the-Hash against primary domain controllers using acquired NTLM hashes to request Kerberos TGTs. | NTLM hash utilization, Kerberos TGT request |
| Internal Propagation | Lateral Movement | Attackers leverage compromised corporate mailboxes of high-value executives to launch internal spearphishing emails to colleagues. | Internal email distribution from compromised user mailboxes |
| Cloud Persistence & Exfiltration | Persistence and Defense Evasion | Attackers use valid cloud credentials and Python-based clients via external proxy infrastructure to register rogue Microsoft Authenticator devices and assign Site Collection Administrator roles. | python-requests/2.28.1, IPs: 179[.]43[.]185[.]226, 72[.]128[.]36[.]36, 213[.]210[.]58[.]97 |

### Main Payload Analysis
The threat actors leverage custom python-requests automation clients to query enterprise cloud APIs directly, routing traffic through proxy networks to evade behavioral analytics. Persistence is achieved by registering malicious Microsoft Authenticator MFA devices against compromised accounts and escalating cloud privileges to Site Collection Administrator. Evasion relies entirely on native administrative tooling, valid cloud credentials, and stolen session tokens that blend seamlessly into legitimate user telemetry.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1078` | Valid Accounts | Attackers authenticate using stolen credentials and hijacked OAuth session tokens. |
| Lateral Movement | `T1550.001` | Application Access Token | Attackers use stolen authentication material to access enterprise cloud resources from remote infrastructure. |
| Privilege Escalation | `T1558.002` | Silver Ticket | Attackers forge Kerberos TGS tickets with injected administrative SIDs. |
| Lateral Movement | `T1550.002` | Pass the Hash | Attackers request a Kerberos TGT from the domain controller using an acquired NTLM hash. |
| Lateral Movement | `T1534` | Internal Spearphishing | Attackers send phishing lures from a compromised internal mailbox to colleagues. |
| Persistence | `T1556.006` | Multi-Factor Authentication | Attackers register unauthorized Microsoft Authenticator devices on compromised accounts. |
| Privilege Escalation | `T1098.003` | Additional Cloud Roles | Attackers assign an external identity as Site Collection Administrator over private repositories. |

### Indicators of Compromise (IOCs)
- **IPs:** `179[.]43[.]185[.]226`, `213[.]210[.]58[.]97`, `72[.]128[.]36[.]36`
- **Domains / URLs:** `itkeyhelp[.]com`

### KQL Hunting Queries
**Hunt 1: Suspicious Python Client Cloud API Access** (`Microsoft Sentinel · OfficeActivity`) — Detects automated cloud data access and enumeration using python-requests user agents associated with extortion campaigns.
```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where UserAgent has "python-requests/2.28.1"
| project TimeGenerated, UserId, ClientIP, Operation, Parameters, UserAgent
```
> **TP/FP Triage Note:** False positives can occur from legitimate internal automation scripts; verify whether the service account or IP address is authorized to execute API automation.

**Hunt 2: External IP Communication with Known Extortion Infrastructure** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Identifies endpoint connections to infrastructure associated with Com-affiliated extortion actors.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteIP in ("179.43.185.226", "213.210.58.97", "72.128.36.36")
| project Timestamp, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
```
> **TP/FP Triage Note:** Benign positives are unlikely given the malicious indicator set; confirm exact match against known threat actor egress points and isolate affected endpoints immediately if communication is verified.

**Hunt 3: Suspicious Sign-ins from Extortion IP Addresses** (`Microsoft Sentinel · SigninLogs`) — Detects cloud authentication attempts originating from known threat actor IP addresses.
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where IPAddress in ("179.43.185.226", "213.210.58.97", "72.128.36.36")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType
```
> **TP/FP Triage Note:** False positives are rare due to the specificity of the indicators; verify if a legitimate user is traveling or using a known VPN egress matching these ranges, otherwise treat as session compromise.

### Actionable Mitigations
- Enforce phishing-resistant MFA (such as FIDO2 security keys or certificate-based authentication) across all enterprise and cloud tenants to neutralize AiTM token theft.
- Block outbound communication and incoming authentication attempts originating from malicious IP addresses (179[.]43[.]185[.]226, 213[.]210[.]58[.]97, 72[.]128[.]36[.]36) and domains (itkeyhelp[.]com).
- Continuously audit Microsoft 365 and cloud tenant role assignments, specifically monitoring for unauthorized additions of Site Collection Administrators and new MFA device registrations.
- Implement Conditional Access policies to restrict legacy authentication protocols and enforce continuous access evaluation (CAE) for session revocation.

**Sources:** Palo Alto Unit 42 — https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/

---
## 2. [HIGH] New Rekoobe Linux Backdoor Variant Discovered
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Rekoobe | **Platforms:** Linux

Researchers have discovered a new variant of the Rekoobe Linux backdoor, derived from Tiny SHell, targeting Linux servers in espionage campaigns. The malware leverages process argument spoofing, XOR-encoded configurations, and core dump suppression to maintain stealth while awaiting inbound C2 connections. Business impact includes full remote system access, arbitrary file transfer, and potential persistent unauthorized control.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Execution | Execution | The malware parses command-line options via getopt() or extracts an embedded configuration block. | getopt() |
| Stealth | Defense Evasion | The process overwrites its arguments and environment variables to masquerade as a legitimate process name like iscsistatd. | execvp(), setenv() |
| Defense Impairment | Defense Evasion | The backdoor disables core dumps using setrlimit() and modifies its SELinux context to unconfined domains. | setrlimit(RLIMIT_CORE, 0), /proc/self/attr/current |
| Command and Control | Command and Control | The process daemonizes and listens on a static configured TCP, UDP, or SCTP port awaiting an authenticated connection. | setsid(), fork(), socket() |

### Main Payload Analysis
The ELF 64-bit binary contains a 0x200-byte marked region encoded via single-byte XOR using the key 0xAA. At runtime, it decodes this block to retrieve its listening configuration parameters. It implements argument spoofing to obscure its identity in process listings, disables core dumps to prevent forensic artifact collection, and mounts an isolated tmpfs directory under /usr/share when executed as root.

```text
iscsistatd -l tcp:0.0.0.0:35895:2e10ed8b541a705934f4c70e18b2a840
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1059.004` | Command and Scripting Interpreter: Unix Shell | The backdoor executes interactive shell commands received over socket connections. |
| Defense Evasion | `T1036.011` | Masquerading: Overwrite Process Arguments | The malware alters its process name and arguments to appear as a benign utility. |
| Defense Evasion | `T1027.013` | Obfuscated Files or Information: Encrypted/Encoded File | Configuration strings are XOR-encoded using a fixed 0xAA key within the binary structure. |
| Command and Control | `T1571` | Non-Standard Port | The backdoor listens for inbound connections on arbitrary non-standard ports specified in configuration. |

### Indicators of Compromise (IOCs)
- **MD5:** `120003feb248a00cf323b661786aa587`, `2e10ed8b541a705934f4c70e18b2a840`, `629cf77e0f29841d2e2ef9d093e8ec30`, `6e1e4094c9ac41f589625f590f3f2d1b`, `a23e0bbca9fbbdf7ef89e2601138cfea`, `b6101b08f4014c30b18ae99d7ecff542`, `bbb7236bbf57c2ccfab767fe1107fe15`
- **IPs:** `172[.]105[.]131[.]142`, `194[.]233[.]171[.]63`, `95[.]179[.]148[.]90`
- **Paths / Registry:** `/var/run/*.lck`, `/usr/share/*`

### KQL Hunting Queries
**Hunt 1: Linux Syslog Unusual Listening Ports or Process Names** (`Microsoft Sentinel · Syslog`) — Hunt for suspicious network or process execution anomalies associated with Tiny Shell or Rekoobe variants on Linux hosts.
```kql
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has_any ("iscsistatd", "tcp:", "udp:", "sctp:") or SyslogMessage has "ListeningConnectionCreated"
```
> **TP/FP Triage Note:** Benign positives may occur from legitimate administrative tools or custom daemons using similar naming conventions; verify process lineage and binary paths.

**Hunt 2: Linux DnsEvents or Network Connections to Known Rekoobe IPs** (`Microsoft Sentinel · Syslog`) — Identify active connections or attempts to communicate with known infrastructure IPs associated with Rekoobe campaigns.
```kql
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has_any ("172.105.131.142", "194.233.171.63", "95.179.148.90")
```
> **TP/FP Triage Note:** False positives could be triggered by shared hosting environments or reallocated cloud IP addresses; cross-reference with internal threat intel and firewall logs.

### Actionable Mitigations
- Perform memory scanning using updated YARA rules targeting Rekoobe strings and embedded XOR structures across all active Linux processes.
- Audit system startup mechanisms, crontabs, systemd unit files, and initialization scripts for unauthorized persistence entries.
- Monitor network perimeters for inbound connections on non-standard ports and restrict unnecessary external listening ports via host firewalls.
- Deploy robust endpoint detection capabilities tailored for Linux environments to detect process argument spoofing and unconfined SELinux context transitions.

**Sources:** Kaspersky Securelist — https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/

---
## 3. [CRITICAL] CrowdStrike & Metasploit Coverage for NemesIIS (CVE-2026-142748)
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** NemesIIS / CVE-2026-142748 Exploit Modules | **Platforms:** Windows Server, IIS, .NET Framework, ASP.NET

NemesIIS (CVE-2026-142748) is an unauthenticated Remote Code Execution vulnerability in Microsoft IIS and ASP.NET. Attackers exploit the runtime compilation pipeline to inject malicious code, harvest machine keys, and execute recon commands via spawned command shells. With Metasploit releasing public exploit modules and active exploitation occurring, organizations must immediately apply .NET Framework security updates and rotate compromised static machine keys.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Unauthenticated attackers exploit the vulnerable ASP.NET runtime compilation pipeline in Microsoft IIS (CVE-2026-142748). | Internet-facing IIS/ASP.NET endpoints |
| Execution | Execution | The IIS worker process spawns a command shell to conduct system reconnaissance or inject malicious payload content into ASP.NET compilation artifacts. | w3wp.exe spawning cmd.exe, .vb and .compiled files |
| Credential Access | Credential Access | Adversaries search for IIS machineKeys or dump ASP.NET AutoGenKeys to establish persistence or forge authentication tokens. | IIS processes accessing web.config / machine.config |
| Persistence | Persistence | Webshells or backdoors are established via modified web application compilation artifacts and static machine keys. | Static machine keys in web.config |

### Main Payload Analysis
The NemesIIS payload targets the ASP.NET runtime compilation pipeline by introducing malicious code into temporary compilation artifacts like .vb and .compiled files. Attackers leverage compromised or static machine keys to maintain persistence and bypass standard authentication mechanisms. Evasion is achieved by blending malicious execution within legitimate worker process activity (w3wp.exe) and leveraging existing framework behaviors.

```text
msf > use auxiliary/scanner/garak/garak_langflow
msf auxiliary(scanner/garak/garak_langflow) > set RHOSTS 10[.]5[.]134[.]138
msf auxiliary(scanner/garak/garak_langflow) > set API_KEY [redacted]
msf auxiliary(scanner/garak/garak_langflow) > set FLOW_ID 776f41d8-1649-4a78-a60e-c52edca467ea
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Exploitation of unauthenticated RCE via CVE-2026-142748 in Microsoft IIS and ASP.NET. |
| Execution | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | IIS worker processes spawning command shells to run reconnaissance commands. |
| Credential Access | `T1552.001` | Unsecured Credentials: Credentials In Files | IIS processes harvesting machine keys or dumping ASP.NET AutoGenKeys. |
| Persistence | `T1505.003` | Server Software Component: Web Shell | Deployment of webshell activity following exploitation of the web server. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2010-0738 [CISA KEV (Due 2022-06-15) | Ransomware | EPSS 73.8% (P99)]`; `CVE-2025-57231 [EPSS 5.6% (P93)]`; `CVE-2026-123890 [CISA KEV (Due 2026-11-23) | EPSS 13.8% (P97)]`; `CVE-2026-142748 [CISA KEV (Due 2026-12-12) | Ransomware | EPSS 99.8% (P100)]`; `CVE-2026-25177 [EPSS 3.1% (P89)]`
- **Domains / URLs:** `hxxp://10[.]5[.]134[.]138:7860/api/v1/run/776f41d8-1649-4a78-a60e-c52edca467ea`
- **Paths / Registry:** `web.config`, `machine.config`

### KQL Hunting Queries
**Hunt 1: IIS Worker Process Spawning Command Shell** (`MDE · DeviceProcessEvents`) — Detects IIS worker processes (w3wp.exe) spawning command-line interpreters indicative of post-exploitation reconnaissance during NemesIIS attacks.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe" and (FileName =~ "cmd.exe" or FileName =~ "powershell.exe")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```
> **TP/FP Triage Note:** False positives may occur if automated administrative scripts or monitoring tools execute commands via IIS; verify parent-child process chains and command-line arguments.

**Hunt 2: Suspicious File Creation in ASP.NET Compilation Directories** (`MDE · DeviceFileEvents`) — Identifies suspicious file creation or modification (.vb, .compiled) during ASP.NET runtime compilation associated with NemesIIS exploitation.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileCreated"
| where FolderPath has "Temporary ASP.NET Files" or FileName endswith ".vb" or FileName endswith ".compiled"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessFileName
```
> **TP/FP Triage Note:** False positives can be generated by legitimate application updates or builds; review accompanying process execution telemetry to confirm true positives.

### Actionable Mitigations
- Install the December 8, 2026 .NET Framework security update on every IIS server hosting ASP.NET applications and reboot systems.
- Enable On-Write Suspicious File Content Visibility, Suspicious Process Prevention, and Script-Based Execution Visibility in Windows endpoint policies.
- Audit and rotate static ASP.NET machine keys using configuration management tools or dedicated content packs to mitigate prior key theft.
- Monitor IIS logs and endpoint detection telemetry for anomalous child processes spawned by w3wp.exe and unexpected configuration file modifications.

**Sources:** CrowdStrike — https://www.crowdstrike.com/en-us/blog/crowdstrike-falcon-platform-defends-against-nemesiis/ | Rapid7 — https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin

---
## 4. [CRITICAL] Critical Keycloak Authentication Bypass Vulnerability Exploited
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown | **Platforms:** Keycloak

A critical authentication bypass vulnerability in Keycloak is being actively exploited in the wild. Threat actors leverage this flaw to hijack standard and administrative accounts without requiring passwords or multi-factor authentication, posing severe risks to identity infrastructure.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Threat actors exploit an authentication bypass flaw in Keycloak to gain unauthorized access. | Keycloak authentication endpoints |

### Main Payload Analysis
The vulnerability allows attackers to directly bypass authentication checks in Keycloak, leading to account takeover. By subverting password and MFA validation routines, attackers acquire full administrative privileges over the affected identity provider deployment.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Threat actors exploit a critical vulnerability in Keycloak to bypass authentication and achieve account takeover. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: Hunt for Keycloak Vulnerable Software Inventory** (`Microsoft Defender XDR · DeviceTvmSoftwareVulnerabilities`) — Identify endpoints or servers hosting vulnerable Keycloak software versions.
```kql
DeviceTvmSoftwareVulnerabilities
| where SoftwareName has "Keycloak"
| project DeviceName, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** False positives may include patched installations if vulnerability assessment signatures are outdated; verify exact software versions manually.

### Actionable Mitigations
- Apply official security updates and patches for Keycloak immediately.
- Monitor authentication logs for abnormal administrative logins originating from unusual IP addresses or lacking expected MFA validation flags.
- Restrict external exposure of administrative Keycloak endpoints using network segmentation or web application firewalls.

**Sources:** BleepingComputer — https://www.bleepingcomputer.com/news/security/critical-keycloak-flaw-reportedly-exploited-to-hijack-accounts/

---
## 5. [CRITICAL] Mitel Details Eight Exploited MiCollab and MiVB SVI Vulnerabilities Added to CISA KEV
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Active Threat Actors | **Platforms:** Mitel MiCollab versions 10.3.0.18 and earlier, MiVB SVI versions R2.1.0.9-5 and earlier

Mitel has disclosed eight actively exploited vulnerabilities affecting MiCollab and MiVB SVI products, which have been promptly added to CISA's Known Exploited Vulnerabilities catalog. Threat actors are actively targeting unpatched communication servers via input validation bypasses, arbitrary file uploads, and command injection flaws to achieve remote code execution. Immediate patching to fixed versions and deployment of vendor hardening guidance is mandatory to prevent complete system compromise.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access & Authentication Bypass | Initial Access | Attackers exploit hardcoded service account credentials or unauthenticated parameter sanitization flaws such as CVE-2026-146879 and CVE-2026-146888 to access conferencing functionality and active conference call identifiers remotely without valid credentials. | Network requests targeting Audio, Web and Video Conferencing (AWV) component endpoints with known conference IDs. |
| Privilege Escalation & Execution | Execution | Adversaries leverage SQL injection, arbitrary file uploads in the client service component (CVE-2026-146868), or parameter sanitization flaws to execute arbitrary OS commands under system or web server privileges. | Malicious file uploads via MiCollab Client Service and command execution through AWV component parameters. |

### Main Payload Analysis
The exploitation chain involves delivering crafted payloads via vulnerable input fields or uploading malicious files through the MiCollab Client Service component. These files and inputs bypass insufficient parameter sanitization and weak input validation checks, executing directly within the context of the web server or as root/system. Attackers achieve remote code execution, access sensitive configuration files, tamper with application data, and disrupt communication services.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Attackers exploit multiple input validation, command injection, and file upload flaws in MiCollab and MiVB SVI components. |
| Execution | `T1059` | Command and Scripting Interpreter | Adversaries leverage SQL injection and parameter sanitization weaknesses to execute arbitrary OS commands. |
| Persistence | `T1505` | Server Software Component | Attackers exploit arbitrary file upload vulnerabilities to place malicious web server components for ongoing access. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-146857 [CISA KEV (Due 2026-12-21) | EPSS 1.6% (P78)]`; `CVE-2026-146859 [CISA KEV (Due 2026-12-21) | EPSS 3.4% (P89)]`; `CVE-2026-146868 [CISA KEV (Due 2026-12-21) | EPSS 2.1% (P83)]`; `CVE-2026-146879 [CISA KEV (Due 2026-12-21) | EPSS 1.6% (P77)]`; `CVE-2026-146888 [CISA KEV (Due 2026-12-21) | EPSS 3.1% (P88)]`; `CVE-2026-155111 [CISA KEV (Due 2026-12-21) | EPSS 1.6% (P78)]`; `CVE-2026-155112 [CISA KEV (Due 2026-12-21) | EPSS 3.2% (P89)]`; `CVE-2026-155117 [CISA KEV (Due 2026-12-21) | EPSS 0.6% (P50)]`; `CVE-2026-155120 [EPSS 2.4% (P85)]`; `CVE-2026-155121 [EPSS 5.4% (P93)]`

### KQL Hunting Queries
**Hunt 1: DeviceTvmSoftwareVulnerabilities MiCollab Check** (`Microsoft Defender XDR · DeviceTvmSoftwareVulnerabilities`) — Identify endpoints running vulnerable versions of Mitel MiCollab matching CVEs.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId in ('CVE-2026-146857', 'CVE-2026-146859', 'CVE-2026-146868', 'CVE-2026-146879', 'CVE-2026-146888', 'CVE-2026-155111', 'CVE-2026-155112', 'CVE-2026-155117')
| project DeviceName, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** False positives include devices with pending inventory sync; verify installed application versions directly on the host to confirm true positives.

### Actionable Mitigations
- Upgrade MiCollab deployments immediately to version 10.3 HF1 (10.3.0.105) or later.
- Upgrade MiVB SVI deployments immediately to version R2.1.0.9-6 or later.
- Apply vendor-provided configuration guidance and execute hardening scripts to limit external exposure.
- Restrict network access to MiCollab and MiVB SVI administrative and conferencing interfaces to trusted internal networks only.

**Sources:** SecurityWeek — https://www.securityweek.com/mitel-details-eight-exploited-micollab-flaws-as-cisa-sounds-alarm/

---
## Appendix: Consolidated Master IOC & CVE Sweep
```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)
let MaliciousMD5 = dynamic(["120003feb248a00cf323b661786aa587", "2e10ed8b541a705934f4c70e18b2a840", "629cf77e0f29841d2e2ef9d093e8ec30", "6e1e4094c9ac41f589625f590f3f2d1b", "a23e0bbca9fbbdf7ef89e2601138cfea", "b6101b08f4014c30b18ae99d7ecff542", "bbb7236bbf57c2ccfab767fe1107fe15"]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where MD5 in~ (MaliciousMD5)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, InitiatingProcessCommandLine;

let MaliciousIPs = dynamic(["172.105.131.142", "179.43.185.226", "194.233.171.63", "213.210.58.97", "72.128.36.36", "95.179.148.90"]);
let MaliciousDomains = dynamic(["10.5.134.138:7860", "itkeyhelp.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2010-0738", "CVE-2025-57231", "CVE-2026-123890", "CVE-2026-142748", "CVE-2026-146857", "CVE-2026-146859", "CVE-2026-146868", "CVE-2026-146879", "CVE-2026-146888", "CVE-2026-155111", "CVE-2026-155112", "CVE-2026-155117", "CVE-2026-155120", "CVE-2026-155121", "CVE-2026-25177"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

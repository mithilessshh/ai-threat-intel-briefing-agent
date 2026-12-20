# Cyber Threat Intelligence & Hunting Briefing — 2026-12-21

> **Executive Overview:** Recent high-impact intelligence highlights active exploitation of vulnerabilities across enterprise applications alongside emerging malware campaigns targeting Linux and cloud environments. Security teams should prioritize patching heavily targeted software and monitoring for identity-centric lateral movement and malicious code injections.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **HIGH** | `EMERGENCY PATCH` | Project Hyenas Identifies Use-After-Free Vulnerability in Linux ksmbd (CVE-2026-89788) | Project Hyenas / Internal Security Research | CVE-2026-89788 |
| 2 | **HIGH** | `BLOCK IOCs & HUNT` | The Com Threat Actor Employs Identity-Centric Extortion and Cloud Lateral Movement | The Com (CL-CRI-1116 / BlackFile / UNC6671) | — |
| 3 | **HIGH** | `BLOCK IOCs & HUNT` | New Rekoobe Linux Backdoor Variant Discovered in the Wild | Rekoobe | — |
| 4 | **CRITICAL** | `EMERGENCY PATCH` | NemesIIS Vulnerability Tracked via CrowdStrike and Metasploit Updates | NemesIIS | CVE-2010-0738, CVE-2025-48703, CVE-2025-57231, CVE-2025-8110... |
| 5 | **HIGH** | `BLOCK IOCs & HUNT` | Threat Actors Push Malware via Fake Fixes in AI Coding Assistant GitHub Issues | Unknown / GitHub Issue Supply Chain Campaign | — |

---
## 1. [HIGH] Project Hyenas Identifies Use-After-Free Vulnerability in Linux ksmbd (CVE-2026-89788)
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Project Hyenas / Internal Security Research | **Platforms:** Linux

Microsoft's Project Hyenas discovered a use-after-free vulnerability in ksmbd, the Linux kernel's SMB server, tracked as CVE-2026-89788. The flaw occurs due to a race condition where a concurrent logoff on a separate SMB3 channel can remove and free a newly created tree entry before the creator finishes accessing it. Exploitation could lead to kernel memory corruption or potential denial of service.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Connection and Tree Creation | Initial Access / Execution | An authenticated, non-guest SMB3 client with multiple bound channels initiates a tree connection, inserting a new entry into the session XArray table under a write lock. | smb2_tree_connect() |
| Concurrent Logoff and Race Condition | Defense Evasion / Denial of Service | A concurrent logoff request arriving over a separate bound channel removes and frees the newly created tree entry while the creating task is still initializing or accessing it without holding a dedicated reference. | ksmbd_conn_wait_idle() |
| Use-After-Free Trigger | Privilege Escalation / System Exploitation | The creating worker thread attempts to read the tree ID from the freed memory region, resulting in a slab use-after-free confirmed via KASAN. | Kernel Address Sanitizer (KASAN) slab allocation/free trace |

### Main Payload Analysis
The vulnerability is a lifetime issue rather than an external file-based malware payload. It arises from improper object reference accounting when pointers are returned from shared kernel tables. The race condition allows a malicious or concurrent client session teardown to invalidate memory accessed during reply building, leading to unpredictable kernel behavior or crashes.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Impact | `T1499` | Endpoint Denial of Service | Triggering a kernel-level use-after-free in ksmbd via concurrent SMB3 channel operations to cause a system crash or denial of service. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-89788 [EPSS 0.7% (P55)]`

### KQL Hunting Queries
**Hunt 1: Linux Kernel Vulnerability Assessment for ksmbd** (`Microsoft Defender Vulnerability Management · DeviceTvmSoftwareVulnerabilities`) — Identify Linux endpoints running vulnerable versions of the kernel or ksmbd components susceptible to CVE-2026-89788.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-89788"
| project DeviceName, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** False positives are unlikely for exact CVE matches; verify host operating system kernel packages to confirm exposure.

### Actionable Mitigations
- Apply the mainline patch or stable backport provided by upstream Linux kernel maintainers for ksmbd.
- Ensure the creator takes an immediate second reference on tree insertion while holding the table lock to prevent premature freeing during logoff.
- Monitor kernel crash logs and dmesg outputs for KASAN slab use-after-free bug reports related to smb2_tree_connect.

**Sources:** Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/17/hyenas-found-missing-reference-ksmbd/

---
## 2. [HIGH] The Com Threat Actor Employs Identity-Centric Extortion and Cloud Lateral Movement
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** The Com (CL-CRI-1116 / BlackFile / UNC6671) | **Platforms:** Active Directory, Microsoft 365, Windows Workstations

Criminal clusters affiliated with The Com are executing identity-centric extortion campaigns against global organizations across multiple sectors. Attackers leverage passkey phishing, AiTM session hijacking, and social engineering to compromise enterprise accounts, subsequently moving laterally across on-premises Active Directory and cloud SaaS tenants. The primary objective is large-scale data exfiltration for multimillion-dollar extortion demands without deploying file-encrypting ransomware.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Attackers deploy passkey-themed phishing lures and Adversary-in-the-Middle (AiTM) proxies to capture OAuth tokens and session cookies. | Passkey-themed phishing domains and AiTM proxy infrastructure. |
| Privilege Escalation | Credential Access | Attackers forge Kerberos Silver Tickets with injected administrative SIDs to elevate privileges and unlock targeted accounts. | Kerberos Silver Ticket generation targeting contractor workstations. |
| Lateral Movement | Lateral Movement | Attackers perform Overpass-the-Hash against primary domain controllers and execute internal spearphishing from compromised mailboxes. | Internal phishing emails sent via compromised mailboxes (User 1). |
| Cloud Persistence & Exfiltration | Persistence | Attackers leverage compromised cloud credentials via Python scripts to register malicious MFA devices and assign administrative cloud roles. | python-requests/2.28.1 user agent; IP addresses: 179[.]43[.]185[.]226, 72[.]128[.]36[.]36, 213[.]210[.]58[.]97 |

### Main Payload Analysis
The threat actors avoid deploying traditional ransomware binaries, instead relying entirely on native administrative tools, automated API requests, and legitimate cloud management functions. They utilize Python-based HTTP client libraries (python-requests/2.28.1) to programmatically interact with cloud APIs and execute bulk data collection. Persistence is established by registering unauthorized Microsoft Authenticator devices and manipulating cloud role assignments, allowing silent access to sensitive enterprise repositories.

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
**Hunt 1: Hunt for Suspicious Python API Client Activity** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Detects automated API requests originating from uncommon user agents or known threat actor IP infrastructure.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteIP in ('179[.]43[.]185[.]226', '72[.]128[.]36[.]36', '213[.]210[.]58[.]97') or InitiatingProcessCommandLine has 'python-requests'
```
> **TP/FP Triage Note:** False positives may occur from legitimate administrative scripts or internal automation tools utilizing Python. Confirm true positive by checking account ownership and subsequent data access logs.

**Hunt 2: Hunt for Cloud MFA Device Registration and Role Modification** (`Microsoft Sentinel · AuditLogs`) — Identifies suspicious additions of authentication methods or elevation of cloud privileges by external or unexpected users.
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ('Register new security info', 'Add member to role', 'Set user property')
| extend InitiatedByStr = tostring(InitiatedBy)
```
> **TP/FP Triage Note:** False positives include authorized IT helpdesk actions or user self-service password and MFA resets. Validate against change management tickets and administrative intent.

### Actionable Mitigations
- Enforce phishing-resistant MFA (such as FIDO2 security keys or certificate-based authentication) to neutralize Adversary-in-the-Middle (AiTM) token theft.
- Monitor and alert on anomalous cloud administrative actions, particularly the registration of new MFA methods and unexpected assignments of Site Collection Administrator roles.
- Block identified malicious IP infrastructure at the perimeter and cloud edge (179[.]43[.]185[.]226, 72[.]128[.]36[.]36, 213[.]210[.]58[.]97) and domain itkeyhelp[.]com.
- Implement continuous session revocation policies and conditional access controls to restrict access to sensitive Microsoft 365 repositories from unmanaged or foreign IP spaces.

**Sources:** Palo Alto Unit 42 — https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/

---
## 3. [HIGH] New Rekoobe Linux Backdoor Variant Discovered in the Wild
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Rekoobe | **Platforms:** Linux

Security researchers discovered a stealthy new variant of the Rekoobe Linux backdoor targeting servers in various espionage and intrusion campaigns. The malware leverages an XOR-encoded configuration, argument spoofing to masquerade as benign system binaries, and memory-hiding tactics to evade traditional detection. It opens a secure, authenticated listening shell that allows threat actors to execute commands and transfer files.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access & Execution | Execution | The ELF binary is executed on the compromised Linux host, reading an XOR-0xAA encoded configuration block marked by 0x55aa bytes. | /usr/share/* |
| Defense Evasion & Masquerading | Defense Evasion | The backdoor disables core dumps via setrlimit, alters its SELinux context to run unconfined, and spoofs process arguments via setenv and execvp to disguise itself as a legitimate daemon like iscsistatd. | iscsistatd |
| Persistence & Daemonization | Defense Evasion | The malware daemonizes via fork, setsid, and chdir, creates a hidden tmpfs mount using unshare, and secures single-instance execution via an AF_UNIX lock socket. | /var/run/*.lck |
| Command and Control | Command and Control | The malware listens on a configured TCP port, awaiting connection and authentication using a pre-shared secret to spawn a reverse shell. | tcp:0.0.0.0:35895:2e10ed8b541a705934f4c70e18b2a840 |

### Main Payload Analysis
The 64-bit ELF payload is derived from the Tiny SHell open-source backdoor. It decodes a static configuration block at runtime using a single-byte XOR key (0xAA). It supports 23 command-line options covering listening or connect-back modes, custom timeouts, and obfuscated stack strings. Evasion mechanisms include process argument spoofing to hide its true command line, disabling core dumps, and elevating its SELinux context.

```text
iscsistatd -l tcp:0.0.0.0:35895:2e10ed8b541a705934f4c70e18b2a840
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1059.004` | Command and Scripting Interpreter: Unix Shell | The backdoor executes received shell commands over an authenticated socket connection. |
| Defense Evasion | `T1036.011` | Masquerading: Overwrite Process Arguments | The malware spoofs its process arguments and name to appear as a legitimate system utility. |
| Defense Evasion | `T1140` | Deobfuscate/Decode Files or Information | The malware decodes an XOR-encrypted configuration block in memory at runtime. |
| Command and Control | `T1571` | Non-Standard Port | The backdoor listens for incoming connections on arbitrary non-standard TCP ports. |

### Indicators of Compromise (IOCs)
- **MD5:** `120003feb248a00cf323b661786aa587`, `2e10ed8b541a705934f4c70e18b2a840`, `629cf77e0f29841d2e2ef9d093e8ec30`, `6e1e4094c9ac41f589625f590f3f2d1b`, `a23e0bbca9fbbdf7ef89e2601138cfea`, `b6101b08f4014c30b18ae99d7ecff542`, `bbb7236bbf57c2ccfab767fe1107fe15`
- **IPs:** `172[.]105[.]131[.]142`, `194[.]233[.]171[.]63`, `95[.]179[.]148[.]90`
- **Paths / Registry:** `/var/run/*.lck`, `/usr/share/`

### KQL Hunting Queries
**Hunt 1: Syslog Suspicious Listening Connections** (`Microsoft Sentinel · Syslog`) — Identify potential unexpected listening ports or network activity associated with custom backdoor bindings.
```kql
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has_any ("tcp:", "udp:") and SyslogMessage has "listen"
| project TimeGenerated, Computer, SyslogMessage
```
> **TP/FP Triage Note:** Benign software may bind to custom ports; cross-reference process execution lists to confirm True Positives.

**Hunt 2: Syslog Tmpfs Mount Activity** (`Microsoft Sentinel · Syslog`) — Detect hidden namespace or tmpfs mounting behaviors typical of stealthy malware installation.
```kql
Syslog
| where TimeGenerated > ago(7d)
| where SyslogMessage has "unshare" or SyslogMessage has "tmpfs"
| project TimeGenerated, Computer, SyslogMessage
```
> **TP/FP Triage Note:** Legitimate container or administrative scripts may use unshare; review surrounding process context.

### Actionable Mitigations
- Scan running process memory using YARA rules specifically targeting Rekoobe and Tiny SHell patterns.
- Inspect persistence locations including crontabs, systemd unit files, and initialization scripts for unauthorized modifications.
- Monitor file integrity and unexpected mount namespaces or tmpfs creation inside protected directories.
- Block identified malicious IP addresses and MD5 hashes at the network perimeter and endpoint security controls.

**Sources:** Kaspersky Securelist — https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/

---
## 4. [CRITICAL] NemesIIS Vulnerability Tracked via CrowdStrike and Metasploit Updates
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** NemesIIS | **Platforms:** Windows Server, Internet Information Services (IIS), .NET Framework

NemesIIS (CVE-2026-142748) is a critical unauthenticated remote code execution vulnerability impacting Microsoft IIS and ASP.NET applications. Threat actors exploit this flaw by introducing malicious code into the ASP.NET runtime compilation pipeline, performing credential harvesting, and spawning command shells. Rapid7 and CrowdStrike telemetry indicate active threat research and exploitation modules becoming publicly available via Metasploit, presenting an immediate business risk of full server compromise.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Adversaries target exposed IIS servers running vulnerable .NET Framework versions to execute unauthenticated RCE via CVE-2026-142748. | HTTP requests targeting ASP.NET web applications |
| Execution | Execution | The IIS worker process spawns command shells or injects malicious payloads into the ASP.NET runtime compilation pipeline. | w3wp.exe spawning cmd.exe; compilation artifacts (.vb and .compiled files) |
| Credential Access & Reconnaissance | Credential Access | Adversaries perform reconnaissance using spawned command shells and harvest IIS machine keys or dump ASP.NET AutoGenKeys. | IIS processes searching for machineKey or AutoGenKeys |

### Main Payload Analysis
The NemesIIS payload targets the ASP.NET runtime compilation pipeline on Windows IIS servers. Attackers inject malicious instructions that write unauthorized script or compiled artifacts (.vb and .compiled files) during on-write compilation stages. Persistence and follow-on access are maintained through web shells or harvested static machine keys, while evasive behavior relies on blending malicious execution inside legitimate IIS worker process threads.

```text
msf > use auxiliary/scanner/garak/garak_langflow
msf auxiliary(scanner/garak/garak_langflow) > set RHOSTS 10.5.134.138
msf auxiliary(scanner/garak/garak_langflow) > set API_KEY [redacted]
msf auxiliary(scanner/garak/garak_langflow) > set FLOW_ID 776f41d8-1649-4a78-a60e-c52edca467ea
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Adversaries exploit unauthenticated CVE-2026-142748 in Microsoft IIS and ASP.NET. |
| Execution | `T1059` | Command and Scripting Interpreter | IIS worker processes spawn command shells to execute reconnaissance and follow-on commands. |
| Credential Access | `T1552` | Unsecured Credentials | IIS processes search for IIS machine keys and dump ASP.NET AutoGenKeys. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2010-0738 [CISA KEV (Due 2022-06-15) | Ransomware | EPSS 73.8% (P99)]`; `CVE-2025-48703 [CISA KEV (Due 2025-11-25) | EPSS 99.7% (P100)]`; `CVE-2025-57231 [EPSS 5.6% (P93)]`; `CVE-2025-8110 [CISA KEV (Due 2026-02-02) | EPSS 78.1% (P100)]`; `CVE-2026-109618 [CISA KEV (Due 2026-10-29) | EPSS 100.0% (P100)]`; `CVE-2026-109619 [CISA KEV (Due 2026-10-29) | EPSS 100.0% (P100)]`; `CVE-2026-123890 [CISA KEV (Due 2026-11-23) | EPSS 13.8% (P97)]`; `CVE-2026-129242 [EPSS 3.5% (P90)]`; `CVE-2026-142748 [CISA KEV (Due 2026-12-12) | Ransomware | EPSS 99.8% (P100)]`; `CVE-2026-22778 [EPSS 18.1% (P97)]`; `CVE-2026-25177 [EPSS 3.1% (P89)]`; `CVE-2026-27626 [EPSS 1.4% (P73)]`; `CVE-2026-54236 [EPSS 2.9% (P88)]`
- **Domains / URLs:** `hxxp://10[.]5[.]134[.]138:7860/api/v1/run/776f41d8-1649-4a78-a60e-c52edca467ea`
- **Paths / Registry:** `/home/tmoose/.msf4/loot/20261026153323_default_10.5.134.138_langflow.garak.c_602925.yaml`, `/tmp/msf-garak-live-venv/bin/python`

### KQL Hunting Queries
**Hunt 1: IIS Worker Process Spawning Command Shells** (`MDE · DeviceProcessEvents`) — Detects IIS worker processes (w3wp.exe) launching command shells (cmd.exe or powershell.exe) indicative of NemesIIS exploitation and post-exploitation reconnaissance.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("cmd.exe", "powershell.exe")
```
> **TP/FP Triage Note:** False positives can occur if administrative scripts or monitoring tools invoke shells via IIS; verify process arguments and parent-child context to confirm True Positives.

**Hunt 2: Suspicious ASP.NET Compilation File Creation** (`MDE · DeviceFileEvents`) — Identifies the creation of script or compiled files during ASP.NET runtime compilation associated with malicious payload injection.
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName endswith ".vb" or FileName endswith ".compiled"
```
> **TP/FP Triage Note:** Legitimate application deployments or updates can write compilation artifacts; review file content, creation timestamp, and associated network connections to confirm True Positives.

### Actionable Mitigations
- Install the Microsoft December 8, 2026 .NET Framework security update for CVE-2026-142748 on all IIS servers and restart services.
- Enable On-Write Suspicious File Content Visibility and Suspicious Process Prevention in endpoint security policies.
- Audit ASP.NET applications for static machine keys, rotate exposed keys, and regenerate keys to prevent persistent session abuse.
- Review endpoint and SIEM detections for w3wp.exe spawning command shells and inspect ASP.NET runtime compilation artifacts.

**Sources:** CrowdStrike — https://www.crowdstrike.com/en-us/blog/crowdstrike-falcon-platform-defends-against-nemesiis/ | Rapid7 — https://www.rapid7.com/blog/post/pt-metasploit-wrapup-nemesiis-php2shell-nvidia-garak-plugin

---
## 5. [HIGH] Threat Actors Push Malware via Fake Fixes in AI Coding Assistant GitHub Issues
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Unknown / GitHub Issue Supply Chain Campaign | **Platforms:** Windows, GitHub

Threat actors are exploiting GitHub issue tracking systems in prominent AI coding assistant repositories, such as OpenAI Codex and Anthropic Claude Code, by posting tailored fake fixes. These comments trick developers into executing malicious PowerShell commands that deploy unauthorized malware. This supply chain tactic compromises developer workstations and risks broader source code integrity.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Adversaries monitor public GitHub issue trackers for popular AI coding assistant repositories and reply to bug reports with deceptive comments. | GitHub Issue Comments |
| Execution | Execution | Victims are social-engineered into copying and executing a malicious PowerShell command directly provided within the GitHub issue response. | powershell.exe |

### Main Payload Analysis
The attack leverages social engineering within legitimate developer collaboration platforms to achieve direct execution on victim workstations. By presenting the malicious script as an authoritative fix for a known issue, attackers bypass typical perimeter defenses and rely on native administrative tools like PowerShell to execute secondary payloads or establish persistence.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1059.001` | Command and Scripting Interpreter: PowerShell | Attackers trick developers into running malicious PowerShell commands provided in GitHub issue comments. |
| Initial Access | `T1195` | Supply Chain Compromise | Threat actors inject malicious advice and payload delivery mechanisms into repository issue trackers. |

### Indicators of Compromise (IOCs)
- **Domains / URLs:** `github[.]com`

### KQL Hunting Queries
**Hunt 1: Hunt for Suspicious PowerShell Execution from Browser or Collaboration Context** (`Microsoft Defender XDR · DeviceProcessEvents`) — Identify instances where PowerShell is executed with suspicious command-line parameters that may have been copied from web browsers or external documentation.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "powershell.exe" or FileName =~ "pwsh.exe"
| where ProcessCommandLine has "iex" or ProcessCommandLine has "Invoke-Expression" or ProcessCommandLine has "DownloadString"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```
> **TP/FP Triage Note:** False positives may occur with legitimate administrative scripts. Confirm True Positives by checking the initiating process and verifying if the user recently visited or interacted with external untrusted code sources.

### Actionable Mitigations
- Educate engineering teams on the risks of copying and pasting code snippets or commands directly from public GitHub issue comments.
- Monitor endpoint telemetry for unauthorized or anomalous PowerShell executions, particularly those invoking web download primitives.
- Enforce strict least-privilege access controls on developer workstations to minimize the blast radius of unexpected script execution.

**Sources:** BleepingComputer — https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/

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
let MaliciousDomains = dynamic(["10.5.134.138:7860", "github.com", "itkeyhelp.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2010-0738", "CVE-2025-48703", "CVE-2025-57231", "CVE-2025-8110", "CVE-2026-109618", "CVE-2026-109619", "CVE-2026-123890", "CVE-2026-129242", "CVE-2026-142748", "CVE-2026-22778", "CVE-2026-25177", "CVE-2026-27626", "CVE-2026-54236", "CVE-2026-89788"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

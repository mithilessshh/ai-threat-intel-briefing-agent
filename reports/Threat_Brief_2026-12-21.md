# Cyber Threat Intelligence & Hunting Briefing — 2026-12-21

## Executive Overview
This CTI briefing highlights critical active threat campaigns, newly detailed vulnerabilities, and active exploitation trends. Key developments include identity-centric cloud extortion operations by The Com, new Linux backdoor variants and kernel vulnerabilities, widespread exploitation of Mitel and Acronis vulnerabilities, and software supply chain attacks leveraging fake fixes in AI coding tool repositories.

| # | Severity | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **CRITICAL** | The Com Identity-Centric Extortion and Cloud Lateral Movement Operations | The Com (Affiliated clusters: CL-CRI-1116 BlackFile/Redact, CL-CRI-1147 Pink, CL-CRI-1192 Helix, CL-CRI-1182 Falcon, CL-CRI-1264 Vortex, CL-CRI-1274 Cinder / UNC6671) | - |
| 2 | **CRITICAL** | Active Exploitation of Mitel MiCollab and MiVB SVI Vulnerabilities Add to CISA KEV | Unknown / Undisclosed Threat Actors | CVE-2026-146857, CVE-2026-146859, CVE-2026-146868, CVE-2026-146879, CVE-2026-146888, CVE-2026-155111, CVE-2026-155112, CVE-2026-155117, CVE-2026-155120, CVE-2026-155121 |
| 3 | **HIGH** | Exploitation of Acronis cPanel Backup Plugin Local Privilege Escalation Flaws | Unknown / Targeted Threat Actors | CVE-2026-152070, CVE-2026-152079, CVE-2026-87887 |
| 4 | **HIGH** | Supply Chain Malware Distribution via Fake Fixes in AI Coding Tool Repositories | Unknown Threat Actor leveraging Social Engineering | - |
| 5 | **HIGH** | New Rekoobe Linux Backdoor Variant Discovered in the Wild with Advanced Stealth Capabilities | Rekoobe | - |
| 6 | **CRITICAL** | Critical Linux Kernel Vulnerabilities: ksmbd Use-After-Free (CVE-2026-89788) and IPv4 TCP Connection Setup Race Condition (CVE-2026-98432) | Project Hyenas / Research Demonstrations (Microsoft, Google Project Zero, Anthropic) | CVE-2026-89788, CVE-2026-98432 |

---
## 1. [CRITICAL] The Com Identity-Centric Extortion and Cloud Lateral Movement Operations
- **Threat Actor / Malware Family:** The Com (Affiliated clusters: CL-CRI-1116 BlackFile/Redact, CL-CRI-1147 Pink, CL-CRI-1192 Helix, CL-CRI-1182 Falcon, CL-CRI-1264 Vortex, CL-CRI-1274 Cinder / UNC6671)
- **Affected Platforms:** Active Directory, Microsoft 365, Azure / Entra ID, Windows Workstations, Cloud SaaS Repositories (OneDrive / SharePoint)

### Executive Summary
Throughout 2026, threat intelligence researchers tracked a major surge in identity-centric extortion operations driven by multiple criminal activity clusters linked to The Com. These actors target global organizations across financial services, healthcare, high technology, and manufacturing. By leveraging help-desk social engineering, passkey-themed phishing lures, Adversary-in-the-Middle (AiTM) proxies, malicious browser extensions, and stolen OAuth session tokens, attackers gain initial enterprise access. They then execute sophisticated on-premises-to-cloud lateral movement—forging Kerberos Silver Tickets, performing Overpass-the-Hash attacks, registering rogue MFA devices, and abusing native administrative roles to exfiltrate massive volumes of sensitive corporate data for multimillion-dollar extortion demands without deploying file-encrypting ransomware.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Stage 1 | Initial Access | Attackers deploy passkey-themed phishing lures, AiTM proxies, and help-desk social engineering / vishing to target corporate employees and high-value executives, capturing authentication data and OAuth session tokens. | AiTM phishing proxy infrastructure, Passkey-themed phishing subdomains/links. |
| Stage 2 | Execution & Persistence | In certain intrusion vectors, threat actors utilize malicious browser extensions installed on victim endpoints to continuously harvest active authentication tokens and session data. | Malicious browser extension payloads, C2 domain itkeyhelp[.]com. |
| Stage 3 | Privilege Escalation | Attackers forge a Kerberos Silver Ticket using a stolen contractor workstation computer account key, injecting administrative SIDs into the Privilege Attribute Certificate (PAC) to escalate access without querying the domain controller. | Forged Kerberos TGS Ticket with injected administrative SIDs. |
| Stage 4 | Lateral Movement & Defense Evasion | Threat actors execute an Overpass-the-Hash technique against the primary domain controller, requesting a Kerberos Ticket Granting Ticket (TGT) using an acquired NTLM hash. | NTLM hash utilization, Kerberos TGT requests. |
| Stage 5 | Credential Access & Internal Propagation | Operating from a compromised high-value executive mailbox, attackers send internal spearphishing emails to additional colleagues across the organization. | Internal phishing messages sent via compromised enterprise mailboxes. |
| Stage 6 | Cloud Expansion & Impact | Attackers connect to M365 cloud APIs via python-requests, register rogue Microsoft Authenticator MFA devices, and assign unauthorized Site Collection Administrator roles over victim OneDrive and SharePoint repositories for mass data exfiltration. | python-requests/2.28.1, IP addresses 179.43.185[.]226, 72.128.36[.]36, and 213.210.58[.]97. |

### Main Payload & Technical Analysis
The primary operational methodology relies heavily on living-off-trusted-identities and abuse of legitimate cloud administrative capabilities rather than traditional malware binaries. Initial footholds are achieved via AiTM phishing and malicious browser extensions to capture session cookies and OAuth tokens. Once inside, actors pivot between on-premises Active Directory domains and M365 cloud tenants. They utilize custom or automated scripts running the python-requests HTTP client to interact directly with cloud management APIs. Persistence and defense evasion are accomplished by registering unauthorized Microsoft Authenticator devices and elevating synchronized cloud identities (such as assigning external accounts as Site Collection Administrators), thereby blending seamlessly into normal administrative traffic and bypassing perimeter defenses.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1078` | Valid Accounts | Authenticated using stolen credentials and hijacked OAuth session tokens. |
| Lateral Movement | `T1550.001` | Application Access Token | Used stolen authentication material and OAuth tokens to access enterprise cloud resources from remote infrastructure. |
| Lateral Movement | `T1550.004` | Web Session Cookie | Hijacked web session cookies via AiTM proxies and malicious browser extensions. |
| Privilege Escalation | `T1558.002` | Silver Ticket | Forged Kerberos TGS tickets with injected administrative SIDs. |
| Defense Evasion | `T1550.002` | Pass the Hash | Requested a Kerberos TGT from the domain controller using an acquired NTLM hash. |
| Lateral Movement | `T1534` | Internal Spearphishing | Sent phishing lures from a compromised internal mailbox to colleagues. |
| Initial Access | `T1078.004` | Cloud Accounts | Accessed Microsoft 365 APIs using valid cloud accounts from external IP addresses. |
| Persistence | `T1556.006` | Multi-Factor Authentication | Registered unauthorized Microsoft Authenticator devices on compromised accounts. |
| Privilege Escalation | `T1098.003` | Additional Cloud Roles | Assigned an external identity as Site Collection Administrator over private repositories. |

### Indicators of Compromise (IOCs)
- **CVEs:** None disclosed in public source
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** None disclosed in public source
- **IP Addresses (Defanged):** `179.43.185[.]226`, `213.210.58[.]97`, `72.128.36[.]36`
- **Domains & URLs (Defanged):** `itkeyhelp[.]com`
- **File Paths / Registry Keys:** None disclosed in public source

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Suspicious Python HTTP Client API Access in Cloud Logs** (`DeviceProcessEvents`) — Detects automated script execution or suspicious python-requests tool usage interacting with administrative interfaces or cloud endpoints.
```kql
DeviceProcessEvents | where InitiatingProcessFileName =~ "python.exe" or CommandLine has "python-requests" | project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```

**Hunt 2: Sweep for Known Com Threat Actor Infrastructure IP Addresses** (`DeviceNetworkEvents`) — Identifies outbound or inbound connections matching known campaign infrastructure IPs associated with token abuse and compliance searches.
```kql
DeviceNetworkEvents | where RemoteIP in ("179.43.185.226", "213.210.58.97", "72.128.36.36") | project Timestamp, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName
```

**Hunt 3: Hunt for Suspicious MFA Device Registration and Cloud Role Modifications** (`AuditLogs`) — Detects newly registered MFA authentication methods (such as Microsoft Authenticator additions) and administrative role assignments in Entra ID / M365.
```kql
AuditLogs | where OperationName in ("User registered security info", "Add member to role", "Set Sita Collection Admin") | project TimeGenerated, OperationName, Initiator = Actor, Target = TargetResources
```

**Hunt 4: Hunt for Suspicious Browser Extension Installation and Activity** (`DeviceRegistryEvents`) — Detects persistence mechanisms or unauthorized extension loads in Chromium-based browsers that could indicate session token harvesting.
```kql
DeviceRegistryEvents | where RegistryKey has "Extensions" and (RegistryValueData has ".crx" or RegistryKey has "Policies\Google\Chrome\ExtensionInstallForcelist") | project Timestamp, DeviceName, AccountName, RegistryKey, RegistryValueData
```

### Detection & Mitigation Takeaways
- Enforce Phishing-Resistant MFA (such as FIDO2 passkeys) across all enterprise and cloud accounts to neutralize AiTM proxy and session token hijacking techniques.
- Monitor and alert on anomalous cloud administrative API requests originating from non-standard user-agents (e.g., raw python-requests) or untrusted external IP ranges.
- Regularly audit Microsoft 365 and Entra ID tenant audit logs for unexpected additions of new MFA authenticator devices and unauthorized modifications to privileged cloud roles (e.g., Site Collection Administrators).
- Implement strict endpoint controls and browser extension management policies to prevent unauthorized or malicious extension installations that harvest session cookies.
- Review Active Directory infrastructure for Kerberos abuse indicators, including unusual TGS ticket requests, Silver Ticket generation patterns, and abnormal SID injection in PAC structures.

### References
- Palo Alto Unit 42 — https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/

---
## 2. [CRITICAL] Active Exploitation of Mitel MiCollab and MiVB SVI Vulnerabilities Add to CISA KEV
- **Threat Actor / Malware Family:** Unknown / Undisclosed Threat Actors
- **Affected Platforms:** Mitel MiCollab versions 10.3.0.18 and earlier, MiVoice Business Solution Virtual Instance (MiVB SVI) versions R2.1.0.9-5 and earlier

### Executive Summary
Mitel has disclosed and detailed eight vulnerabilities in its MiCollab and MiVoice Business Solution Virtual Instance (MiVB SVI) products that have been actively exploited in the wild. Following these disclosures, CISA added all eight vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog. The flaws encompass critical issues such as arbitrary file upload, command injection, SQL injection, and hardcoded service account credentials, leading to remote code execution (RCE) with administrative or web server privileges.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Stage 1: Initial Access | Initial Access | Threat actors leverage vulnerabilities such as CVE-2026-146879 (hardcoded service account credentials allowing unauthenticated access to conference functionality) or CVE-2026-146888 (unauthenticated command injection requiring prior knowledge of an active conference call identifier) to gain entry without valid administrative authentication. | HTTP/HTTPS requests targeting conferencing functionality and AWV components using hardcoded credentials or malicious conference call parameters. |
| Stage 2: Execution | Execution | Attackers exploit parameter sanitization gaps, insecure web server configurations, or insufficient input validation (e.g., CVE-2026-146857, CVE-2026-146859, CVE-2026-155111, CVE-2026-155112, CVE-2026-155120, and CVE-2026-155121) to execute arbitrary commands or pre-staged malicious content within the context of the web server or system privileges. | Malformed input parameters, SQL queries yielding command execution, and HTTP requests triggering command injection vectors. |
| Stage 3: Persistence / Compromise | Persistence | Using the arbitrary file upload vulnerability in the MiCollab Client Service component (CVE-2026-146868), authenticated attackers upload specially crafted files to achieve RCE in the web server context, allowing them to access sensitive data and tamper with application configurations. | Crafted payload files uploaded via vulnerable file upload endpoints in MiCollab Client Service. |

### Main Payload & Technical Analysis
The exploits leverage a combination of unauthenticated and authenticated entry points into Mitel components, notably the Audio, Web and Video Conferencing (AWV), MiCollab Client Service, and NuPoint Unified Messaging (NPM) modules. Vulnerabilities like CVE-2026-146868 permit arbitrary file uploads leading to web server RCE, while command injection flaws (e.g., CVE-2026-146888, CVE-2026-155120, CVE-2026-155121) enable remote attackers to execute arbitrary system commands, bypass security controls, and deploy persistent web shells or backdoors.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Exploitation of vulnerabilities in Mitel MiCollab and MiVB SVI components such as arbitrary file upload and command injection. |
| Execution | `T1059` | Command and Scripting Interpreter | Executing arbitrary OS commands via command injection flaws in the AWV component. |
| Persistence | `T1505.003` | Server Software Component: Web Shell | Utilizing arbitrary file upload vulnerabilities (CVE-2026-146868) to upload web server files for persistent RCE. |

### Indicators of Compromise (IOCs)
- **CVEs:** CVE-2026-146857, CVE-2026-146859, CVE-2026-146868, CVE-2026-146879, CVE-2026-146888, CVE-2026-155111, CVE-2026-155112, CVE-2026-155117, CVE-2026-155120, CVE-2026-155121
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** None disclosed in public source
- **IP Addresses (Defanged):** None disclosed in public source
- **Domains & URLs (Defanged):** None disclosed in public source
- **File Paths / Registry Keys:** None disclosed in public source

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Suspicious Process Execution from Web Server Context** (`DeviceProcessEvents`) — Detects unexpected child processes spawned by web server or conferencing service processes, indicating potential command injection or RCE.
```kql
DeviceProcessEvents | where InitiatingProcessFileName in~ ("httpd.exe", "apache.exe", "java.exe", "node.exe") or InitiatingProcessFolderPath contains "micollab" | project Timestamp, DeviceName, InitiatingProcessFileName, ProcessCommandLine, FileName
```

**Hunt 2: Hunt for Web Server File Drops and Artifacts** (`DeviceFileEvents`) — Identifies newly written script or executable files in web application directories, catching arbitrary file upload exploits.
```kql
DeviceFileEvents | where FolderPath contains "micollab" or FolderPath contains "awv" | where FileName endswith ".jsp" or FileName endswith ".php" or FileName endswith ".aspx" or FileName endswith ".sh" | project Timestamp, DeviceName, ActionType, FolderPath, FileName
```

**Hunt 3: Vulnerability Assessment Hunt for Vulnerable MiCollab Software** (`DeviceTvmSoftwareVulnerabilities`) — Finds hosts running vulnerable versions of MiCollab or MiVB SVI based on software inventory data.
```kql
DeviceTvmSoftwareVulnerabilities | where SoftwareVendor == "Mitel" and (SoftwareName contains "MiCollab" or SoftwareName contains "MiVB SVI") | project DeviceName, SoftwareName, SoftwareVersion, CveId
```

### Detection & Mitigation Takeaways
- Upgrade MiCollab deployments immediately to version 10.3 HF1 (10.3.0.105) and MiVB SVI to version R2.1.0.9-6.
- Apply Mitel-provided configuration guidance and the official hardening script to reduce exposure on untrusted networks.
- Restrict network accessibility for MiCollab and MiVB SVI instances so they are not exposed directly to untrusted public networks without a VPN or strict firewall controls.
- Conduct thorough forensic triage and log reviews on exposed instances to detect signs of pre-existing compromise per CISA BOD 26-04 recommendations.
- Monitor web server directories and process execution trees for unauthorized script creation or anomalous command-line arguments.

### References
- SecurityWeek — https://www.securityweek.com/mitel-details-eight-exploited-micollab-flaws-as-cisa-sounds-alarm/

---
## 3. [HIGH] Exploitation of Acronis cPanel Backup Plugin Local Privilege Escalation Flaws
- **Threat Actor / Malware Family:** Unknown / Targeted Threat Actors
- **Affected Platforms:** Linux, cPanel & WHM, Acronis Backup plugin for cPanel & WHM

### Executive Summary
Acronis has issued security warnings and updates addressing multiple vulnerabilities in its Backup plugin for cPanel & WHM, confirming that CVE-2026-152070 and CVE-2026-152079 have been actively exploited in limited, targeted attacks in the wild. The vulnerabilities permit local privilege escalation via improper authorization in system log collection and OS command injection. CISA has added the flaws to its Known Exploited Vulnerabilities catalog. Organizations are urged to update immediately to version 1.9.3.1039 (HF5) or 1.9.3.1040 (HF6), or downgrade version 1.9.4 deployments to version 1.9.3 until fully patched versions become available.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Stage 1 | Initial Access | Threat actors leverage vulnerabilities within web management panels or third-party backup plugins such as the Acronis Backup plugin for cPanel & WHM. | Acronis Backup plugin for cPanel & WHM |
| Stage 2 | Privilege Escalation | Exploitation of CVE-2026-152070 (improper authorization in system log collection) and CVE-2026-152079 (OS command injection) to escalate privileges locally on the host system. | CVE-2026-152070, CVE-2026-152079, CVE-2026-87887 |
| Stage 3 | Persistence & Defense Evasion | Attackers establish persistence or tamper with system operations by modifying protection plans and configuring unauthorized pre- or post-commands in Backup Options. | Modified protection plans, pre- and post-commands in Backup Options, compromised API client credentials |

### Main Payload & Technical Analysis
The exploit vector relies on exploiting improper authorization mechanisms during system log collection and OS command injection weaknesses within the Acronis cPanel Backup plugin. Successful exploitation enables unauthorized local users to elevate privileges and execute arbitrary commands in the context of higher-privileged service accounts or root. Attackers leverage these capabilities to modify backup configurations, inject pre/post backup execution scripts, and manipulate API client credentials to maintain unauthorized control.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Privilege Escalation | `T1068` | Exploitation for Privilege Escalation | Exploiting CVE-2026-152070 and CVE-2026-152079 to achieve local privilege escalation via command injection and improper authorization. |
| Execution | `T1059` | Command and Scripting Interpreter | Leveraging OS command injection flaws within plugin log collection and execution routines to run unauthorized commands. |
| Persistence | `T1098` | Account Manipulation | Compromising and manipulating API client credentials and backup protection plans. |

### Indicators of Compromise (IOCs)
- **CVEs:** CVE-2026-152070, CVE-2026-152079, CVE-2026-87887
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** None disclosed in public source
- **IP Addresses (Defanged):** None disclosed in public source
- **Domains & URLs (Defanged):** None disclosed in public source
- **File Paths / Registry Keys:** None disclosed in public source

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Anomalous Child Processes Spawned by cPanel or Acronis Backup Services** (`DeviceProcessEvents`) — Identify potential OS command injection or privilege escalation resulting from web plugin or backup process execution.
```kql
DeviceProcessEvents | where InitiatingProcessFileName has_any ("cpanel", "whm", "acronis", "backup") | where ProcessCommandLine has_any ("sh", "bash", "python", "perl", "nc", "wget", "curl") | project TimeGenerated, DeviceName, InitiatingProcessFileName, ProcessCommandLine, AccountName
```

**Hunt 2: Detect Unauthorized File Modifications in cPanel Backup Directories** (`DeviceFileEvents`) — Detect modifications to configuration files, pre/post command scripts, or backup settings associated with the plugin.
```kql
DeviceFileEvents | where FolderPath has "acronis" or FolderPath has "cpanel" | where ActionType in ("FileCreated", "FileModified") | project TimeGenerated, DeviceName, ActionType, FileName, FolderPath, ActorFileName
```

**Hunt 3: Vulnerability Assessment Sweep for Vulnerable Acronis cPanel Plugin Versions** (`DeviceTvmSoftwareVulnerabilities`) — Scan endpoints for software inventory showing unpatched Acronis Backup plugin versions for cPanel & WHM.
```kql
DeviceTvmSoftwareVulnerabilities | where SoftwareVendor has "Acronis" and SoftwareName has "cPanel" | project DeviceName, SoftwareName, SoftwareVersion, CveId
```

### Detection & Mitigation Takeaways
- Immediately update the Acronis Backup plugin for cPanel & WHM to version 1.9.3.1039 (HF5) or version 1.9.3.1040 (HF6) as applicable.
- If running version 1.9.4 of the plugin, downgrade immediately to version 1.9.3 until an official patch for 1.9.4 is released.
- Review system configurations and check for unexpected modifications to protection plans, including suspicious pre- or post-commands configured within Backup Options.
- Rotate and replace all API client credentials immediately if any system compromise is suspected.
- Monitor web server and cPanel child process execution for unauthorized shell invocation or scripting tools.

### References
- SecurityWeek — https://www.securityweek.com/fresh-acronis-cpanel-backup-plugin-flaws-exploited-in-attacks/

---
## 4. [HIGH] Supply Chain Malware Distribution via Fake Fixes in AI Coding Tool Repositories
- **Threat Actor / Malware Family:** Unknown Threat Actor leveraging Social Engineering
- **Affected Platforms:** Windows, GitHub, PowerShell

### Executive Summary
Threat actors are actively poisoning open-source software supply chains by responding to legitimate GitHub issues within popular AI coding tool repositories, such as OpenAI's Codex and Anthropic's Claude Code. These comments present tailored 'fake fixes' designed to trick developers into copying and executing malicious PowerShell commands that install secondary payloads on developer endpoints.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Stage 1: Initial Access | Initial Access | Threat actors monitor public GitHub issues for high-profile AI coding tool repositories (e.g., OpenAI Codex, Anthropic Claude Code) and inject malicious comments containing fraudulent troubleshooting steps or code fixes. | GitHub issue comment replies containing malicious social engineering lures. |
| Stage 2: Execution | Execution | Developers fall victim to social engineering, copying the provided PowerShell command from the GitHub issue thread and executing it locally in their command line shell. | powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -Command [...] |
| Stage 3: Persistence & Payload Delivery | Defense Evasion / Execution | The executed PowerShell snippet initiates remote connections to download and stage secondary malicious payloads directly onto the developer workstation. | Downloaded scripts and dropped executable payloads in user profile directories. |

### Main Payload & Technical Analysis
The main payload relies on a PowerShell-based downloader script delivered via social engineering. When the user executes the supplied command from the GitHub issue thread, PowerShell downloads and executes secondary stage artifacts while attempting to bypass execution policy restrictions. The objective is to establish persistence, harvest developer credentials or source code, and compromise downstream development environments.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1195` | Supply Chain Compromise | Injecting malicious fake fixes into public GitHub issue discussions of AI coding tools. |
| Execution | `T1059.001` | Command and Scripting Interpreter: PowerShell | Tricking users into executing obfuscated or direct PowerShell commands copied from repository issue boards. |
| Defense Evasion | `T1218` | System Binary Proxy Execution | Using native Windows management tools like PowerShell to fetch and execute remote payloads. |

### Indicators of Compromise (IOCs)
- **CVEs:** None disclosed in public source
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** None disclosed in public source
- **IP Addresses (Defanged):** None disclosed in public source
- **Domains & URLs (Defanged):** None disclosed in public source
- **File Paths / Registry Keys:** `powershell.exe`

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Suspicious PowerShell Execution from Downloaded Snippets** (`DeviceProcessEvents`) — Detects instances where PowerShell is executed with parameters commonly used to bypass execution policies or hide terminal windows, often associated with copy-paste attacks from the web.
```kql
DeviceProcessEvents | where Timestamp > ago(7d) | where FileName in~ ("powershell.exe", "pwsh.exe") | where ProcessCommandLine has "ExecutionPolicy" and (ProcessCommandLine has "Bypass" or ProcessCommandLine has "Hidden") | project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```

**Hunt 2: Hunt for Anomalous Outbound Connections from PowerShell** (`DeviceNetworkEvents`) — Identifies network connections initiated directly by PowerShell or script interpreters that might indicate payload downloading from remote hosting servers.
```kql
DeviceNetworkEvents | where Timestamp > ago(7d) | where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe") | project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl, RemotePort
```

**Hunt 3: Hunt for Executable File Drops in User Profile Directories** (`DeviceFileEvents`) — Detects new executable files dropped into user profile directories, temporary folders, or hidden paths by script interpreters.
```kql
DeviceFileEvents | where Timestamp > ago(7d) | where ActionType == "FileCreated" | where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe") | where FolderPath has "AppData" or FolderPath has "Temp" or FolderPath has "Users" | project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath
```

### Detection & Mitigation Takeaways
- Educate developer teams regarding supply chain threats, specifically avoiding blind copy-pasting of commands from GitHub issues, PRs, or public forums.
- Enforce constrained language mode or strict PowerShell execution policies via Group Policy / Intune where feasible.
- Monitor developer endpoints for anomalous outbound network connections originating from shell interpreters.
- Implement repository monitoring or automated alerts for newly created comments on critical internal or open-source repositories containing script execution commands.
- Ensure Endpoint Detection and Response (EDR) agents are deployed across all developer workstations with behavioral monitoring enabled.

### References
- BleepingComputer — https://www.bleepingcomputer.com/news/security/fake-fixes-in-openai-codex-claude-code-github-issues-push-malware/

---
## 5. [HIGH] New Rekoobe Linux Backdoor Variant Discovered in the Wild with Advanced Stealth Capabilities
- **Threat Actor / Malware Family:** Rekoobe
- **Affected Platforms:** Linux

### Executive Summary
Security researchers at Kaspersky GERT have uncovered a sophisticated new variant of the Rekoobe Linux backdoor, derived from the open-source Tiny SHell. This variant introduces advanced stealth and defense evasion mechanisms, including XOR-encoded configurations, process argument spoofing to masquerade as legitimate services like iscsistatd, disabling of core dumps, manipulation of SELinux security contexts to run unconfined, and creation of isolated private namespaces using tmpfs. The malware acts as a persistent backdoor, listening on static network ports and requiring cryptographic authentication before executing remote shell commands and facilitating file transfers.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Stage 1: Execution | Execution | The ELF binary is initiated on the target system. Upon execution, it performs a self-re-execution pattern to enable process argument spoofing by setting the environment variable __ and calling execvp(). | iscsistatd |
| Stage 2: Defense Evasion & Stealth | Defense Evasion | The malware disables core dumps by setting RLIMIT_CORE to zero using setrlimit() and modifies its SELinux security context to unconfined via /proc/self/attr/current to avoid restrictions. | /proc/self/attr/current |
| Stage 3: Privilege Escalation & Isolation | Privilege Escalation | Running with root privileges, the malware utilizes unshare(CLONE_NEWNS) and changes mount propagation to mount an isolated tmpfs filesystem over a randomly selected directory within /usr/share. | /usr/share/<random> |
| Stage 4: Persistence & Instance Locking | Persistence | The malware daemonizes itself via fork(), setsid(), and chdir("/"). It binds an abstract UNIX domain socket named after its own process /var/run/%s.lck to ensure only a single instance runs at a time. | /var/run/<name>.lck |
| Stage 5: Command and Control | Command and Control | The malware enters listening mode on a configured network port (e.g., TCP 35895), awaiting incoming connections which are authenticated and encrypted using AES and SHA-1 keys derived from a shared secret and salt. | 0.0.0.0:35895 |

### Main Payload & Technical Analysis
The core payload is an ELF 64-bit binary lacking section headers to impede static analysis and reverse engineering. It embeds an XOR-encoded configuration block (using fixed key 0xAA) located between 0x55aa markers. When executed, it decodes this block containing startup arguments and listener specifications, uses process argument spoofing to hide its true operational nature under names like iscsistatd, and utilizes cryptographic validation via AES and SHA-1 to secure C2 communications against unauthorized interaction.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1059.004` | Command and Scripting Interpreter: Unix Shell | The backdoor spawns interactive shells allowing operators to execute arbitrary Unix shell commands over the socket connection. |
| Defense Evasion | `T1036.011` | Masquerading: Overwrite Process Arguments | The malware overwrites its process arguments and environment variables to masquerade as a benign system process such as iscsistatd. |
| Defense Evasion | `T1027.013` | Obfuscated Files or Information: Encrypted/Encoded File | The malware configuration block is stored XOR-encoded with a 0xAA fixed key. |
| Defense Evasion | `T1140` | Deobfuscate/Decode Files or Information | The embedded configuration block is dynamically decoded into memory at runtime using an XOR routine. |
| Defense Evasion | `T1685` | Disable or Modify Tools | The malware disables core dumps via setrlimit and alters SELinux attributes to run in an unconfined domain. |
| Command and Control | `T1573.001` | Encrypted Channel: Symmetric Cryptography | C2 communication streams are protected using AES encryption and SHA-1 key derivation. |
| Command and Control | `T1571` | Non-Standard Port | The backdoor listens on non-standard ports such as TCP 35895 for incoming connections. |
| Exfiltration | `T1041` | Exfiltration Over C2 Channel | The backdoor supports downloading and uploading files over the established C2 communication channel. |

### Indicators of Compromise (IOCs)
- **CVEs:** None disclosed in public source
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** `120003feb248a00cf323b661786aa587`, `2e10ed8b541a705934f4c70e18b2a840`, `629cf77e0f29841d2e2ef9d093e8ec30`, `6e1e4094c9ac41f589625f590f3f2d1b`, `a23e0bbca9fbbdf7ef89e2601138cfea`, `b6101b08f4014c30b18ae99d7ecff542`, `bbb7236bbf57c2ccfab767fe1107fe15`
- **IP Addresses (Defanged):** `172[.]105[.]131[.]142`, `194[.]233[.]171[.]63`, `95[.]179[.]148[.]90`
- **Domains & URLs (Defanged):** None disclosed in public source
- **File Paths / Registry Keys:** `/var/run/*.lck`, `/usr/share/*`, `/proc/self/exe`, `/proc/self/attr/current`, `/etc/crontab`, `/etc/rc.local`

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Suspicious Process Execution with Masqueraded Arguments** (`DeviceProcessEvents`) — Detects Linux ELF binaries that may be spoofing their process arguments or running unusual names like iscsistatd from non-standard directories.
```kql
DeviceProcessEvents | where ActionType == "ProcessCreated" | where ProcessCommandLine has_any ("iscsistatd", "xntova.exe", "rpcbind", "dmisp") or FolderPath !has "/usr/bin" and FolderPath !has "/bin" | project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine
```

**Hunt 2: Network Sweep for Non-Standard Listening Ports Associated with Backdoors** (`DeviceNetworkEvents`) — Identifies local network listening behavior on high or unusual ports typical of backdoor daemons.
```kql
DeviceNetworkEvents | where ActionType == "ListeningConnection" | where LocalPort in (35895) | project Timestamp, DeviceName, LocalIP, LocalPort, InitiatingProcessFileName, InitiatingProcessCommandLine
```

**Hunt 3: File Drop and Tmpfs Mount Activity Sweep** (`DeviceFileEvents`) — Hunts for suspicious files dropped in shared or temporary locations or anomalies related to hidden mount activities.
```kql
DeviceFileEvents | where FolderPath has "/usr/share/" or FolderPath has "/var/run/" | where ActionType == "FileCreated" | project Timestamp, DeviceName, InitiatingProcessAccountName, FolderPath, FileName
```

### Detection & Mitigation Takeaways
- Deploy memory-scanning YARA rules to inspect running Linux processes, as process names and open ports alone are insufficient to catch argument-spoofed variants.
- Monitor endpoint telemetry for unexpected process argument modifications, environment variable manipulation, and unconfined SELinux context transitions.
- Inspect cron jobs, systemd service units, and initialization scripts (/etc/rc.local, /etc/init.d/) regularly to detect persistence mechanisms established alongside backdoors.
- Restrict root privileges and audit kernel namespace creation (unshare) capabilities where feasible to limit tmpfs-based isolation techniques.
- Implement strict network segmentation and egress filtering to detect anomalous outbound or inbound connections on non-standard listening ports.

### References
- Kaspersky Securelist — https://securelist.com/new-rekoobe-variant-linux-backdoor/122374/

---
## 6. [CRITICAL] Critical Linux Kernel Vulnerabilities: ksmbd Use-After-Free (CVE-2026-89788) and IPv4 TCP Connection Setup Race Condition (CVE-2026-98432)
- **Threat Actor / Malware Family:** Project Hyenas / Research Demonstrations (Microsoft, Google Project Zero, Anthropic)
- **Affected Platforms:** Linux Kernel 4.4 and later (ksmbd component and IPv4 TCP stack), Ubuntu Linux, Debian Linux, Red Hat Enterprise Linux (RHEL)

### Executive Summary
Recent security disclosures highlight two critical vulnerabilities in the Linux kernel: CVE-2026-89788 in the ksmbd in-kernel SMB server and CVE-2026-98432 in the IPv4 TCP connection setup handler. CVE-2026-89788 is a use-after-free vulnerability caused by missing reference tracking during concurrent session logoff and tree connection creation. CVE-2026-98432 is a race condition affecting IPv4 TCP socket option handling, which can be triggered on standard single-connection setups without requiring Multipath TCP (MPTCP) as previously assumed. Demonstrations by security researchers and AI-driven code scanning frameworks (Project Hyenas/MDASH) confirm the potential for kernel-level memory corruption and arbitrary code execution.

### Attack Chain Breakdown (All Stages)
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Attackers or researchers initiate contact with the vulnerable Linux host over network services, specifically targeting the kernel's built-in ksmbd SMB3 server or inbound IPv4 TCP connection endpoints. | Network connection requests targeting SMB ports or TCP services with specialized packet structures or IP fragments. |
| Execution | Execution | For CVE-2026-98432, fragmented TCP packets without port numbers are manipulated via receive-side scaling (RSS) to land on different CPU cores simultaneously, causing a race condition during IPv4 connection setup where IP options are read after being freed. For CVE-2026-89788, a concurrent logoff command races against a tree connection establishment on a multi-channel SMB session. | Custom researcher scripts / test harnesses using KASAN (Kernel Address Sanitizer) to monitor memory states. |
| Privilege Escalation / Defense Evasion | Privilege Escalation | Exploitation of kernel-level use-after-free vulnerabilities allows attackers to corrupt kernel memory, potentially leading to arbitrary code execution with root privileges directly within the kernel space, bypassing user-space controls. | Kernel-level execution exploiting race condition timing windows. |

### Main Payload & Technical Analysis
The underlying technical mechanism for CVE-2026-89788 involves a race condition in ksmbd where a newly inserted tree connection object is visible to session teardown (logoff) before the creator holds an independent reference. When a concurrent logoff frees the memory entry, the worker building the reply executes a use-after-free read on the freed pointer. For CVE-2026-98432, the Linux kernel hands connection request IP options to a new socket without copying them; a badly timed retransmission or packet fragmentation forces multiple processor cores to handle the connection concurrently, leading to a use-after-free when one core frees options while another reads them. Both flaws can corrupt kernel memory and theoretically lead to remote code execution as root.

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Privilege Escalation | `T1068` | Exploitation for Privilege Escalation | Exploiting kernel use-after-free vulnerabilities (CVE-2026-89788 and CVE-2026-98432) to execute code as root. |
| Initial Access | `T1190` | Exploit Public-Facing Application | Targeting network services exposed by the Linux kernel (ksmbd and IPv4 TCP stack). |

### Indicators of Compromise (IOCs)
- **CVEs:** CVE-2026-89788, CVE-2026-98432
- **SHA-256 Hashes:** None disclosed in public source
- **SHA-1 / MD5 Hashes:** None disclosed in public source
- **IP Addresses (Defanged):** None disclosed in public source
- **Domains & URLs (Defanged):** None disclosed in public source
- **File Paths / Registry Keys:** None disclosed in public source

### KQL Hunting Queries (MDE & Microsoft Sentinel)
**Hunt 1: Hunt for Unusual Kernel Crash or KASAN Events in System Logs** (`DeviceLogFiles`) — Identify potential kernel panics, slab corruption warnings, or KASAN memory error traces indicating triggered use-after-free conditions.
```kql
DeviceLogFiles | where FileName endswith "dmesg" or FileName == "syslog" | where LogContent has_any ("KASAN", "use-after-free", "slab", "kernel BUG", "general protection fault") | project TimeGenerated, DeviceName, LogContent
```

**Hunt 2: Network Traffic Analysis for Fragmented TCP / IP Options** (`DeviceNetworkEvents`) — Detect anomalous inbound TCP connection patterns or fragmented packets directed at sensitive Linux services.
```kql
DeviceNetworkEvents | where ActionType == "InboundConnectionAccepted" | summarize ConnectionCount = count() by RemoteIP, LocalPort, bin(Timestamp, 5m) | where ConnectionCount > 1000
```

**Hunt 3: Vulnerability Management Assessment for Vulnerable Linux Kernels** (`DeviceTvmSoftwareVulnerabilities`) — Identify Linux endpoints running unpatched kernels susceptible to CVE-2026-89788 and CVE-2026-98432.
```kql
DeviceTvmSoftwareVulnerabilities | where SoftwareName has "linux-kernel" or SoftwareName has "kernel" | project DeviceName, SoftwareName, SoftwareVersion, CveId
```

### Detection & Mitigation Takeaways
- Upgrade Linux kernel packages immediately to patched versions addressing CVE-2026-89788 and CVE-2026-98432.
- Reboot endpoints after kernel installation to ensure the running kernel image is updated.
- Be aware that disabling Multipath TCP (MPTCP) is insufficient to mitigate CVE-2026-98432; a full kernel patch is required.
- Implement network-level filtering or nftables rules where applicable to drop incoming IPv4 TCP packets carrying unauthorized IP header options if patching is delayed.
- Monitor system logs (dmesg/syslog) for kernel warnings, KASAN alerts, or slab allocation errors that may indicate exploitation attempts.

### References
- Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/17/hyenas-found-missing-reference-ksmbd/
- The Hacker News — https://thehackernews.com/2026/12/google-finds-new-way-to-trigger.html

---
## Appendix: Consolidated Master IOC Sweep Query
- **Total Public SHA-256:** 0 | **IPs:** 6 | **Domains:** 1 | **CVEs:** 15

```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR / Sentinel)
let MaliciousIPs = dynamic(["172.105.131.142", "179.43.185.226", "194.233.171.63", "213.210.58.97", "72.128.36.36", "95.179.148.90"]);
let MaliciousDomains = dynamic(["itkeyhelp.com"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2026-146857", "CVE-2026-146859", "CVE-2026-146868", "CVE-2026-146879", "CVE-2026-146888", "CVE-2026-152070", "CVE-2026-152079", "CVE-2026-155111", "CVE-2026-155112", "CVE-2026-155117", "CVE-2026-155120", "CVE-2026-155121", "CVE-2026-87887", "CVE-2026-89788", "CVE-2026-98432"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

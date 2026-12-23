# Cyber Threat Intelligence & Hunting Briefing — 2026-12-23

> **Executive Overview:** Recent high-impact threats include critical remote code execution vulnerabilities in Node.js and ScanWorkX, along with active exploitation of Trellix appliance flaws. Additionally, adversaries are leveraging advanced adversary-in-the-middle phishing kits like Demon Cookies to bypass multi-factor authentication on enterprise cloud platforms.

| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **CRITICAL** | `EMERGENCY PATCH` | Critical JSON.parse Remote Code Execution and Denial of Service Vulnerability in Node.js (CVE-2026-143945) | Unknown / Public PoC Available | CVE-2026-143945 |
| 2 | **CRITICAL** | `EMERGENCY PATCH` | Multiple Critical Vulnerabilities Discovered in ScanWorkX Software | Unknown / Rapid7 Advisory Findings | CVE-2026-113805, CVE-2026-113806, CVE-2026-113807 |
| 3 | **CRITICAL** | `EMERGENCY PATCH` | Critical Trellix HX Appliance Flaws Linked to Zero-Day Attacks | Unknown / Unattributed Threat Actor | CVE-2026-107101, CVE-2026-107105, CVE-2026-13403 |
| 4 | **HIGH** | `BLOCK IOCs & HUNT` | New Demon Cookies Phishing Kit Enables Microsoft 365 Account Takeover Bypassing MFA | Demon Cookies | — |
| 5 | **CRITICAL** | `EMERGENCY PATCH` | W3C Account Password Hashes Compromised via Critical HTML Validator Flaw | Unknown | — |

---
## 1. [CRITICAL] Critical JSON.parse Remote Code Execution and Denial of Service Vulnerability in Node.js (CVE-2026-143945)
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Public PoC Available | **Platforms:** Node.js 26 (versions prior to 26.15.1), Node.js 27 alpha (versions prior to 27.0.0-alpha.0.4.0)

A critical memory corruption vulnerability in the JSON.parse function of V8 (CVE-2026-143945) affects Node.js 26 and allows unauthenticated attackers to trigger a denial of service or achieve remote code execution. Exploitation requires sending deeply nested, malformed JSON documents to internet-facing Node.js applications. Organizations must immediately upgrade to Node.js 26.15.1 or later to eliminate exposure.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Malformed JSON request | Initial Access | An unauthenticated attacker transmits a deeply nested, malformed JSON payload to an internet-facing endpoint that passes untrusted input directly to JSON.parse(). | HTTP request containing malformed JSON |
| Memory corruption | Execution | The parser throws a SyntaxError, but the Node.js process continues running with corrupted memory states despite application-level error handling. | CWE-416 Use-After-Free in V8 14.6 |
| Crash or code execution | Impact | The Node.js process crashes causing a denial of service, or under specific deployment conditions (such as lack of reverse proxy and attacker-controlled response sizes), executes arbitrary code. | Trojan:JS/CVE-2026-143945.DA!MTB, Trojan:JS/CVE-2026-143945.DD!MTB |
| Post-exploitation | Discovery and Execution | Following successful RCE, attackers execute reconnaissance commands or download secondary payloads via command-line utilities piped directly into a shell. | whoami, id, uname, curl, wget, sh, bash |

### Main Payload Analysis
CVE-2026-143945 is a use-after-free vulnerability in the V8 JavaScript engine JSON parser. When parsing specifically crafted, deeply nested malformed JSON, a SyntaxError is thrown while memory corruption persists in the running process. Delivery occurs via standard HTTP requests containing malicious JSON payloads. While denial of service is readily triggered via public proof-of-concept code, achieving remote code execution requires specific application constraints including direct HTTP access without an intermediate reverse proxy and controllable response sizing.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Attacker sends malformed JSON to an internet-facing Node.js application endpoint. |
| Execution | `T1059.004` | Command and Scripting Interpreter: Unix Shell | Commands are executed through spawned shell interpreters like sh or bash. |
| Discovery | `T1033` | System Owner/User Discovery | Adversaries execute system discovery commands such as whoami and id. |
| Discovery | `T1082` | System Information Discovery | Adversaries query system information using commands such as uname. |
| Command and Control | `T1105` | Ingress Tool Transfer | Payloads are downloaded from remote servers using curl or wget utilities. |
| Impact | `T1499.004` | Endpoint Denial of Service: Application or System Exploitation | Targeted Node.js processes crash due to memory corruption errors. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-143945 [EPSS 17.7% (P97)]`

### KQL Hunting Queries
**Hunt 1: Node.js Processes Spawning a Shell** (`Microsoft Defender XDR · DeviceProcessEvents`) — Detects Node.js processes spawning command shell interpreters which may indicate post-exploitation activity or interactive webshell usage.
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("node", "nodejs", "node.exe")
| where FileName in~ ("sh", "bash", "dash", "zsh", "ksh", "cmd.exe", "powershell.exe", "pwsh.exe")
| project Timestamp, DeviceId, DeviceName, AccountName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
> **TP/FP Triage Note:** Legitimate build tools or package manager scripts may spawn shells; review initiating process arguments and parent command line context to verify benign administrative activity.

**Hunt 2: Node.js Processes Downloading and Piping Payloads to Shell** (`Microsoft Defender XDR · DeviceProcessEvents`) — Identifies Node.js runtimes initiating curl or wget commands piped directly to a shell interpreter for staging secondary payloads.
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("node", "nodejs")
| where FileName in~ ("sh", "bash", "dash")
| where ProcessCommandLine has_any ("curl", "wget") and ProcessCommandLine has_any ("| sh", "| bash", "|sh", "|bash")
| project Timestamp, DeviceId, DeviceName, AccountName, InitiatingProcessCommandLine, ProcessCommandLine
```
> **TP/FP Triage Note:** Unambiguous malicious indicator; any match strongly suggests remote payload staging and requires immediate incident response isolation.

### Actionable Mitigations
- Upgrade Node.js 26 installations immediately to version 26.15.1 or later, and Node.js 27 alpha builds to 27.0.0-alpha.0.4.0 or later.
- Restart all running Node.js processes and completely rebuild container images utilizing vulnerable Node.js base images.
- Deploy a robust HTTP reverse proxy (such as nginx) in front of Node.js applications to restrict direct HTTP access and mitigate known RCE exploit conditions.
- Utilize Microsoft Defender Vulnerability Management to identify and inventory vulnerable Node.js runtimes across servers, containers, and developer environments.

**Sources:** Microsoft Security Blog — https://www.microsoft.com/en-us/security/blog/2026/12/22/defending-against-critical-json-parse-vulnerability-node-js/

---
## 2. [CRITICAL] Multiple Critical Vulnerabilities Discovered in ScanWorkX Software
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Rapid7 Advisory Findings | **Platforms:** ScanWorkX, Windows

Rapid7 discovered three unauthenticated vulnerabilities (CVE-2026-113805, CVE-2026-113806, and CVE-2026-113807) in ScanWorkX, a barcode-driven warehouse solution. These flaws allow unauthenticated attackers to achieve remote code execution via insecure .NET BinaryFormatter deserialization, perform arbitrary file writes, and enumerate server directories. Successful exploitation can lead to full system compromise of hosts running the ScanWorkX service.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Reconnaissance | Discovery | An unauthenticated attacker sends a crafted XML request to the ScanWorkX service on port 20001 targeting the <GetIconFiles> function to enumerate files and act as a path existence oracle. | <GetIconFiles><Dir>C:\</Dir></GetIconFiles> |
| Exploitation - File Write | Persistence | An attacker uses the unauthenticated <DropLabel> function to write arbitrary text-based files to arbitrary system paths, enabling the creation of webshells or malicious scripts. | <DropLabel>C:\inetpub\wwwroot\shell.aspx</DropLabel><Contents>...</Contents> |
| Exploitation - Remote Code Execution | Execution | An attacker submits a base64-encoded gadget chain payload inside the <LabelArchive> element to the network listener on port 20001, which is subsequently deserialized using .NET BinaryFormatter to execute commands in the context of the service account. | <LabelArchive>AAEAAAD.....</LabelArchive> |

### Main Payload Analysis
The main payload relies on unauthenticated .NET BinaryFormatter deserialization inside the AXInterface.dll library. An attacker submits a crafted XML packet containing a base64-encoded serialized object to port 20001. The NetworkListener.Listener.GetLabelArchive function extracts the inner text, passes it through AXInterface.LabelArchive.Load and StringToObject, and directly invokes BinaryFormatter().Deserialize without type constraints or a SerializationBinder, triggering gadget chains for remote code execution.

```text
public static object StringToObject(string base64EncodedValue)
{
byte[] array = Convert.FromBase64String(base64EncodedValue);
using MemoryStream memoryStream = new MemoryStream(array, 0, array.Length);
memoryStream.Write(array, 0, array.Length);
memoryStream.Position = 0L;
return new BinaryFormatter().Deserialize(memoryStream);
}
```

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Execution | `T1203` | Exploitation for Client Execution | Attackers exploit unauthenticated .NET BinaryFormatter deserialization to achieve remote code execution via port 20001. |
| Persistence | `T1105` | Ingress Tool Transfer | Attackers leverage an arbitrary file write vulnerability to drop malicious scripts and payloads onto the host file system. |
| Discovery | `T1083` | File and Directory Discovery | Attackers utilize the directory listing function to enumerate top-level files and verify paths via an existence oracle. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-113805`; `CVE-2026-113806`; `CVE-2026-113807`

### KQL Hunting Queries
**Hunt 1: ScanWorkX Unusual Inbound Network Connections** (`MDE · DeviceNetworkEvents`) — Detect inbound network traffic hitting the ScanWorkX service port 20001 from external or unexpected internal sources.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "InboundConnectionAccepted" and RemotePort == 20001
```
> **TP/FP Triage Note:** Legitimate warehouse barcode scanners or client applications connecting to ScanWorkX will trigger this rule; verify the legitimacy of the source IP address.

**Hunt 2: ScanWorkX Software Vulnerability Discovery via TVM** (`MDE · DeviceTvmSoftwareVulnerabilities`) — Identify hosts running vulnerable versions of ScanWorkX software associated with CVE-2026-113805, CVE-2026-113806, or CVE-2026-113807.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId in ("CVE-2026-113805", "CVE-2026-113806", "CVE-2026-113807")
```
> **TP/FP Triage Note:** True positive indicates an unpatched ScanWorkX instance present in the environment requiring immediate patching.

### Actionable Mitigations
- Apply the official vendor patch supplied by ScanWorkX / Cloud Inventory immediately.
- Restrict network access to port 20001, ensuring the service is only accessible from trusted internal warehouse devices and never exposed directly to the internet.
- Monitor network logs for anomalous traffic patterns targeting port 20001.
- Implement endpoint monitoring to detect unexpected child processes spawned by the ScanWorkX service account.

**Sources:** Rapid7 — https://www.rapid7.com/blog/post/ve-cve-2026-113805-cve-2026-113806-cve-2026-113807-cloud-inventory-scanworkx

---
## 3. [CRITICAL] Critical Trellix HX Appliance Flaws Linked to Zero-Day Attacks
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown / Unattributed Threat Actor | **Platforms:** Trellix HX Appliances, Trellix NX Appliances, Trellix EX Appliances, Trellix FX Appliances, Trellix AX Appliances, Trellix VX Appliances, Trellix CMS Appliances

Organizations utilizing internet-accessible Trellix HX appliances face critical security risks following confirmed in-the-wild zero-day exploitation. Attackers leverage remote unauthenticated attack vectors to achieve full device takeover. Trellix has released critical updates to remediate three distinct high-severity vulnerabilities affecting these endpoint security monitoring platforms.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Exploitation & Initial Access | Initial Access | Attackers leverage unauthenticated remote exploitation vectors against internet-accessible Trellix HX appliances to bypass authentication or execute remote commands. | CVE-2026-13403 (SSRF/RCE), CVE-2026-107105 (Auth Bypass/Arbitrary File Upload) |
| Information Disclosure & Post-Exploitation | Credential Access / Discovery | Attackers exploit authentication bypass vectors to expose restricted appliance information. | CVE-2026-107101 (Authentication Bypass exposing restricted info) |

### Main Payload Analysis
The main payload mechanics involve chained exploitation of critical server-side request forgery, arbitrary file upload, and authentication bypass vulnerabilities. These flaws enable remote, unauthenticated threat actors to take full control of exposed Trellix HX appliances. Trellix updates include remediation routines intended to help identify and remove deployed malicious code remnants.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | Attackers exploit unauthenticated vulnerabilities (CVE-2026-13403, CVE-2026-107105) against internet-accessible Trellix HX appliances. |
| Discovery | `T1083` | File and Directory Discovery | Attackers leverage authentication bypass flaws to access restricted system information on targeted appliances. |

### Indicators of Compromise (IOCs)
- **CVEs (KEV & EPSS):** `CVE-2026-107101 [EPSS 0.7% (P55)]`; `CVE-2026-107105 [EPSS 0.7% (P55)]`; `CVE-2026-13403 [EPSS 0.7% (P54)]`

### KQL Hunting Queries
**Hunt 1: Trellix HX Software Vulnerabilities Inventory** (`Microsoft Defender XDR · DeviceTvmSoftwareVulnerabilities`) — Identify all enterprise assets running vulnerable versions of Trellix software containing CVE-2026-13403, CVE-2026-107105, or CVE-2026-107101.
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId in ("CVE-2026-13403", "CVE-2026-107105", "CVE-2026-107101") or SoftwareName has "Trellix"
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
```
> **TP/FP Triage Note:** False positives include devices running patched software versions where vulnerability inventories have not yet refreshed; verify actual appliance patch levels directly.

### Actionable Mitigations
- Apply emergency patches released by Trellix immediately to address CVE-2026-13403, CVE-2026-107105, and CVE-2026-107101.
- Restrict external internet accessibility for administrative interfaces of Trellix HX, NX, EX, FX, AX, VX, and CMS appliances.
- Review internal asset management systems to confirm automatic updates deployed by Trellix on December 12 have successfully executed.

**Sources:** SecurityWeek — https://www.securityweek.com/critical-trellix-vulnerabilities-linked-to-zero-day-attacks/

---
## 4. [HIGH] New Demon Cookies Phishing Kit Enables Microsoft 365 Account Takeover Bypassing MFA
- **Action:** `BLOCK IOCs & HUNT` | **Actor / Family:** Demon Cookies | **Platforms:** Microsoft 365, Windows, Browser

Security researchers have uncovered Demon Cookies, an Adversary-in-the-Middle (AitM) and phishing kit designed to compromise Microsoft 365 accounts while bypassing multi-factor authentication (MFA). The attack utilizes phishing lures disguised as Adobe Sign agreements and calendar invitations, redirecting users through fake verification routines to harvest credentials and session tokens. Successful exploitation leads to unauthorized account access and subsequent reconnaissance activities.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | Victims receive phishing emails featuring Adobe Sign request lures with funding agreement PDFs or calendar invites containing malicious links. | Lures referencing noacss[.]pk |
| Credential Harvesting | Credential Access | Users are directed to a fake Adobe sign-in page, followed by a browser-local validation routine and redirection to a Microsoft 365 lookalike login page. | f1maimigp[.]com |
| Session Hijacking | Credential Access | The adversary captures session cookies and credentials via the AitM proxy infrastructure to achieve account takeover. | Admin panel hosted on IP 94[.]154[.]32[.]198 port 8443 |

### Main Payload Analysis
Demon Cookies uses Flask and Werkzeug-based backend panels alongside advanced client-side JavaScript. It attempts backend polling via office_poll.php before falling back to a locally generated client-side nine-digit verification code stored in localStorage and sessionStorage. The infrastructure relies on fallback domains and includes an operator authenticator prompt.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1566.002` | Phishing: Spearphishing Link | Victims receive phishing emails containing malicious links disguised as Adobe Sign agreements and calendar invitations. |
| Credential Access | `T1588.002` | Obtain Capabilities: Tool | Operators deploy the Demon Cookies phishing kit to harvest Microsoft 365 credentials and session tokens. |
| Credential Access | `T1185` | Browser Session Hijacking | Adversaries intercept session data via an Adversary-in-the-Middle proxy mechanism to bypass MFA. |

### Indicators of Compromise (IOCs)
- **IPs:** `94[.]154[.]32[.]198`
- **Domains / URLs:** `f1maimigp[.]com`, `noacss[.]pk`, `refund[.]ac`

### KQL Hunting Queries
**Hunt 1: Hunt for Suspicious Microsoft 365 Sign-in Anomalies** (`Microsoft Sentinel · SigninLogs`) — Detect rapid or anomalous M365 sign-ins from suspicious IP locations that may indicate session hijacking.
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| summarize StartTime = min(TimeGenerated), EndTime = max(TimeGenerated), IPCount = dcount(IPAddress), AppCount = dcount(AppDisplayName) by UserPrincipalName
| where IPCount > 1 or AppCount > 1
```
> **TP/FP Triage Note:** False positives can occur due to VPN usage, roaming profiles, or mobile device network switching. Confirm True Positives by verifying unusual geolocation changes combined with impossible travel or anomalous user agent strings.

**Hunt 2: Network Connections to Demon Cookies Infrastructure** (`Microsoft Defender XDR · DeviceNetworkEvents`) — Identify endpoint network connections pointing to known Demon Cookies domains and infrastructure.
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and (RemoteUrl has "f1maimigp.com" or RemoteUrl has "noacss.pk" or RemoteUrl has "refund.ac" or RemoteIP == "94.154.32.198")
```
> **TP/FP Triage Note:** False positives are unlikely given the specificity of the indicators unless legitimate security research is underway. Confirm True Positives by checking the initiating process and browser context.

### Actionable Mitigations
- Block all known IOC domains (f1maimigp[.]com, noacss[.]pk, refund[.]ac) and IP address 94[.]154[.]32[.]198 at the web gateway and firewall level.
- Enforce Phishing-Resistant MFA such as FIDO2 security keys or certificate-based authentication to render AitM proxy phishing kits ineffective.
- Monitor Microsoft Entra ID sign-in logs for impossible travel, atypical locations, and rapid multi-session logins.
- Deploy robust email filtering rules to detect and quarantine inbound messages containing spoofed Adobe Sign requests and calendar invitation lures.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/new-demon-cookies-phishing-kit-enables.html

---
## 5. [CRITICAL] W3C Account Password Hashes Compromised via Critical HTML Validator Flaw
- **Action:** `EMERGENCY PATCH` | **Actor / Family:** Unknown | **Platforms:** Nu HTML Checker (vnu.jar, vnu.war, npm vnu-jar package, Docker image), Java

An unknown threat actor compromised the World Wide Web Consortium (W3C) by exploiting a critical unauthenticated remote code execution flaw in the Nu HTML Checker. The attacker pivoted through internal systems using harvested SSH keys and credentials, stealing account password hashes, member records, and staff mailboxes before detection 32 hours later. Organizations running self-hosted instances of the validator are at severe risk and must upgrade immediately.

### Attack Chain
| Stage | Tactic | Technical Behavior | Commands / Artifacts |
| :--- | :--- | :--- | :--- |
| Initial Access | Initial Access | The attacker exploited an unauthenticated remote code execution flaw (GHSA-h42g-x9f9-rgvr) in the public HTML validator service by abusing Schematron schema processing to invoke Java functions via the bundled Saxon component. | HTTP requests targeting the validator endpoint with malicious schema or preset parameters. |
| Execution | Execution | Leveraged the Saxon component's capability to execute arbitrary system commands and read files on the server without authentication. | Java extension calls via Saxon-PE/EE or bundled Saxon 9.1 in vnu.jar. |
| Credential Access & Discovery | Credential Access | The attacker gathered SSH keys, system passwords, and configuration/backup credentials found locally on the compromised validator server. | SSH keys and system configuration files. |
| Lateral Movement & Collection | Lateral Movement | Used harvested credentials to move deeper into internal systems, accessing source code repositories, configuration management systems, member databases, and staff mailboxes. | SSH connections using stolen credentials. |

### Main Payload Analysis
The vulnerability resides in how the Nu HTML Checker processed schemas, allowing an external user to submit arbitrary Schematron schemas that invoked Java extension calls via the bundled Saxon component. This enabled unauthenticated remote code execution and arbitrary file reads on vulnerable deployments including vnu.jar, vnu.war, the npm vnu-jar package, and Docker images. Attackers utilized the resultant command execution to harvest credentials, access internal network resources, and exfiltrate sensitive data such as password hashes and mailboxes.

### MITRE ATT&CK Mapping
| Tactic | ID | Technique | Observed Procedure |
| :--- | :--- | :--- | :--- |
| Initial Access | `T1190` | Exploit Public-Facing Application | The attacker exploited a critical RCE vulnerability in the public-facing Nu HTML Checker web service. |
| Execution | `T1203` | Exploitation for Client Execution | Abused Schematron schema processing to invoke Java functions and execute system commands. |
| Credential Access | `T1552` | Unsecured Credentials | Harvested SSH keys and system passwords from configuration and backup files on the compromised server. |
| Lateral Movement | `T1021.004` | Remote Services: SSH | Used stolen SSH keys and credentials to pivot across internal systems. |

### Indicators of Compromise (IOCs)
- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*

### KQL Hunting Queries
**Hunt 1: Hunt for Unusual Inbound Requests to HTML Validator** (`Microsoft Sentinel · AuditLogs`) — Identify abnormal access patterns or external connections to self-hosted validation servers.
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has "Validator" or OperationName has "Schema"
| summarize RequestCount = count() by CallerIPAddress = tostring(InitiatedBy.user.userPrincipalName), OperationName
```
> **TP/FP Triage Note:** False positives may occur from legitimate automated testing tools; confirm True Positives by checking for anomalous schema parameters or downstream command execution.

**Hunt 2: Detect Unauthorized Process Execution from Java Runtimes** (`Microsoft Defender XDR · DeviceProcessEvents`) — Detect instances where the Java process running the HTML validator spawns unexpected child shells or commands.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName has "java" and FileName in ("cmd.exe", "sh", "bash", "powershell.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```
> **TP/FP Triage Note:** Legitimate administrative scripts running via Java could trigger this; verify True Positives by examining command line arguments for schema paths or malicious payloads.

### Actionable Mitigations
- Upgrade Nu HTML Checker immediately to version 26.12.22 or later.
- Isolate public-facing validation services from internal networks and sensitive databases.
- Rotate all credentials, SSH keys, TLS certificates, and database passwords accessible by the validator service account.
- Implement a reverse proxy in front of unpatched instances to filter out requests containing unauthorized schema or preset parameters.

**Sources:** The Hacker News — https://thehackernews.com/2026/12/hacker-breaches-w3c-via-critical-html.html

---
## Appendix: Consolidated Master IOC & CVE Sweep
```kql
// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)
let MaliciousIPs = dynamic(["94.154.32.198"]);
let MaliciousDomains = dynamic(["f1maimigp.com", "noacss.pk", "refund.ac"]);
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;

let TrackedCVEs = dynamic(["CVE-2026-107101", "CVE-2026-107105", "CVE-2026-113805", "CVE-2026-113806", "CVE-2026-113807", "CVE-2026-13403", "CVE-2026-143945"]);
DeviceTvmSoftwareVulnerabilities
| where CveId in~ (TrackedCVEs)
| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;
```

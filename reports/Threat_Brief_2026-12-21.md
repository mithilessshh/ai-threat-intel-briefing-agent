# Daily Cybersecurity Threat Briefing — 2026-12-21

## Executive Overview
Recent threat intelligence highlights active social engineering campaigns leveraging AI coding assistants like OpenAI Codex and Claude Code to distribute malware via PowerShell commands on GitHub, alongside critical infrastructure attacks and significant kernel vulnerabilities such as CVE-2026-98432 impacting Linux TCP implementations.

## 1. [HIGH] Fake Fixes in GitHub Issues for OpenAI Codex and Claude Code Push Malware
Threat actors are replying to GitHub bug reports in prominent projects such as OpenAI's Codex and Anthropic's Claude Code with malicious PowerShell commands disguised as fake fixes to install malware on developer endpoints.

- **MITRE ATT&CK:** T1059.001, T1204.002
- **Sources:** BleepingComputer

**Starter KQL Hunt:**
```kql
DeviceProcessEvents | where ProcessCommandLine has "powershell" and (ProcessCommandLine has "iex" or ProcessCommandLine has "DownloadString" or ProcessCommandLine has "Invoke-Expression") | project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

## 2. [CRITICAL] Google Discovers New Method to Trigger Critical Linux Kernel TCP Use-After-Free Vulnerability
Google Project Zero demonstrated a new technique to trigger a critical Linux kernel race condition (CVE-2026-98432) over ordinary TCP connections without requiring Multipath TCP (MPCP), affecting unpatched systems running Linux kernel version 4.4 and later.

- **CVEs:** CVE-2026-98432
- **MITRE ATT&CK:** T1068, T1499
- **Sources:** The Hacker News

**Starter KQL Hunt:**
```kql
DeviceNetworkEvents | where RemotePort == 22 or RemotePort == 80 or RemotePort == 443 | summarize ConnectionCount = count() by DeviceName, RemoteIP | where ConnectionCount > 1000
```

## 3. [HIGH] Hacker Sentenced for Russian-Backed Attacks on U.S. Energy Sector
A hacker was sentenced to 100 months in prison for collaborating with a Russian state-sponsored group to breach and disrupt critical oil and gas infrastructure facilities across the United States.

- **MITRE ATT&CK:** T0831, T0821
- **Sources:** BleepingComputer

**Starter KQL Hunt:**
```kql
DeviceLogonEvents | where LogonType in ("Network", "RemoteInteractive") | summarize AttemptCount = count() by DeviceName, AccountName, IpAddress | where AttemptCount > 50
```

## 4. [MEDIUM] Konami Discloses Data Breach Impacting Up to 2.24 Million Accounts
Japanese gaming company Konami reported that hackers accessed systems storing legacy account data dating back to 2003 on its online store platform, Konami Style.

- **MITRE ATT&CK:** T1190, T1530
- **Sources:** BleepingComputer

**Starter KQL Hunt:**
```kql
SigninLogs | where ResultType != 0 | summarize FailedLogons = count() by UserPrincipalName, IPAddress | where FailedLogons > 20
```

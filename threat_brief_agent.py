from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
from datetime import datetime, timedelta, timezone
from time import mktime
from typing import List, Tuple

import feedparser
import trafilatura
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from google import genai
from pydantic import BaseModel, Field

# Prevent any sluggish RSS server from hanging the runner
socket.setdefaulttimeout(15)

IST = timezone(timedelta(hours=5, minutes=30))
MODEL_NAME = "gemini-3.5-flash-lite"
SEEN_HISTORY_PATH = "reports/seen_stories.json"
MAX_STORIES_PER_BRIEF = 6

# Tier-1 primary threat research blogs + Tier-2 breaking news/advisories
FEEDS = {
    # Tier-1 Deep Technical CTI (payloads, kill chains, IOCs)
    "Microsoft Security Blog": ("tier1", "https://www.microsoft.com/en-us/security/blog/feed/"),
    "Google Cloud Threat Intel (Mandiant/GTIG)": ("tier1", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"),
    "The DFIR Report": ("tier1", "https://thedfirreport.com/feed/"),
    "Cisco Talos": ("tier1", "https://blog.talosintelligence.com/rss/"),
    "Palo Alto Unit 42": ("tier1", "https://unit42.paloaltonetworks.com/feed/"),
    "Check Point Research": ("tier1", "https://research.checkpoint.com/feed/"),
    "Kaspersky Securelist": ("tier1", "https://securelist.com/feed/"),
    "SentinelLabs": ("tier1", "https://www.sentinelone.com/labs/feed/"),
    "SANS ISC": ("tier1", "https://isc.sans.edu/rssfeed.xml"),
    "CrowdStrike": ("tier1", "https://www.crowdstrike.com/en-us/blog/feed"),
    "Cofense": ("tier1", "https://cofense.com/feed"),
    "Rapid7": ("tier1", "https://www.rapid7.com/rss.xml"),
    # Tier-2 Advisories & Breaking Security News
    "CISA Advisories": ("tier2", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    "BleepingComputer": ("tier2", "https://www.bleepingcomputer.com/feed/"),
    "The Hacker News": ("tier2", "https://feeds.feedburner.com/TheHackersNews"),
    "SecurityWeek": ("tier2", "https://feeds.feedburner.com/securityweek"),
    "The Record": ("tier2", "https://therecord.media/feed"),
    "Krebs on Security": ("tier2", "https://krebsonsecurity.com/feed/"),
}


# ---------------- PYDANTIC SCHEMAS ----------------

class ClusteredTopic(BaseModel):
    canonical_title: str
    article_indices: List[int]
    severity: str  # Critical, High, Medium, Low
    primary_cves: List[str] = Field(default_factory=list)
    why_actionable: str


class TriageResult(BaseModel):
    executive_overview: str
    selected_topics: List[ClusteredTopic]


class AttackChainStage(BaseModel):
    stage: str
    tactic: str
    technical_details: str
    commands_or_artifacts: str


class MitreMapping(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str
    observed_procedure: str


class IocCollection(BaseModel):
    sha256_hashes: List[str] = Field(default_factory=list)
    sha1_md5_hashes: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    domains_and_urls: List[str] = Field(default_factory=list)
    file_paths_and_registry: List[str] = Field(default_factory=list)
    cves: List[str] = Field(default_factory=list)


class HuntingQuery(BaseModel):
    title: str
    target_table: str
    purpose: str
    kql: str


class DetailedThreatAdvisory(BaseModel):
    headline: str
    severity: str
    threat_actor_or_family: str
    affected_platforms: List[str]
    executive_summary: str
    attack_chain: List[AttackChainStage]
    main_payload_analysis: str
    mitre_attack_mapping: List[MitreMapping]
    iocs: IocCollection
    hunting_queries: List[HuntingQuery]
    detection_and_mitigation: List[str]
    sources: List[str]


# ---------------- DEDUPLICATION HISTORY ----------------

def normalize_title(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def url_hash(url: str) -> str:
    return hashlib.sha256((url or "").strip().lower().encode("utf-8")).hexdigest()[:16]


def load_seen_history(retention_days: int = 14) -> dict:
    if not os.path.exists(SEEN_HISTORY_PATH):
        return {"entries": []}
    try:
        with open(SEEN_HISTORY_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {"entries": []}

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    kept = []
    for entry in data.get("entries", []):
        try:
            seen_dt = datetime.fromisoformat(entry["seen_at"])
            if seen_dt >= cutoff:
                kept.append(entry)
        except Exception:
            continue
    return {"entries": kept}


def save_seen_history(history: dict) -> None:
    os.makedirs("reports", exist_ok=True)
    with open(SEEN_HISTORY_PATH, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)


def is_already_covered(article: dict, history: dict) -> bool:
    u_hash = url_hash(article["link"])
    norm_t = normalize_title(article["title"])
    art_words = set(w for w in norm_t.split() if len(w) > 3)

    for entry in history.get("entries", []):
        if u_hash in entry.get("url_hashes", []):
            return True
        prev_words = set(w for w in entry.get("normalized_title", "").split() if len(w) > 3)
        if art_words and prev_words:
            overlap = len(art_words & prev_words) / max(len(art_words), len(prev_words))
            if overlap >= 0.72:
                return True
    return False


# ---------------- DETERMINISTIC IOC PRE-EXTRACTOR ----------------

PRIVATE_IP_PREFIXES = ("10.", "127.", "0.", "192.168.", "169.254.", "224.", "255.")


def defang(indicator: str) -> str:
    s = indicator.strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    if "[.]" not in s:
        s = s.replace(".", "[.]")
    return s


def refang(indicator: str) -> str:
    s = indicator.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    return s


def is_valid_public_ip(ip_str: str) -> bool:
    clean = refang(ip_str)
    parts = clean.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if any(n < 0 or n > 255 for n in nums):
        return False
    if clean.startswith(PRIVATE_IP_PREFIXES):
        return False
    if nums[0] == 172 and 16 <= nums[1] <= 31:
        return False
    if clean in {"1.1.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4"}:
        return False
    return True


def extract_raw_iocs(full_text: str) -> dict:
    if not full_text:
        return {"cves": [], "sha256": [], "sha1_md5": [], "ips": [], "defanged_domains_urls": []}

    cves = sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,7}\b", full_text, flags=re.IGNORECASE)))
    cves = [c.upper() for c in cves]

    sha256 = sorted(set(re.findall(r"\b[a-fA-F0-9]{64}\b", full_text)))
    sha256_joined = " ".join(sha256).lower()

    sha1_raw = re.findall(r"\b[a-fA-F0-9]{40}\b", full_text)
    md5_raw = re.findall(r"\b[a-fA-F0-9]{32}\b", full_text)
    sha1_md5 = sorted(
        set(h for h in (sha1_raw + md5_raw) if h.lower() not in sha256_joined)
    )

    ip_pattern = r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)){3}\d{1,3}\b"
    ips = sorted(set(defang(ip) for ip in re.findall(ip_pattern, full_text) if is_valid_public_ip(ip)))

    # Capture explicitly defanged URLs and domains (very high signal on CTI blogs)
    defanged_urls = re.findall(r"\bhxxps?://[^\s<>'\"\\)]+", full_text, flags=re.IGNORECASE)
    defanged_domains = re.findall(
        r"\b(?:[a-zA-Z0-9-]+\[\.\])+[a-zA-Z]{2,10}(?:/[^\s<>'\"\\)]*)?",
        full_text,
    )
    domains_urls = sorted(set(d.rstrip(".,;:") for d in (defanged_urls + defanged_domains)))

    return {
        "cves": cves[:25],
        "sha256": sha256[:40],
        "sha1_md5": sha1_md5[:30],
        "ips": ips[:30],
        "defanged_domains_urls": domains_urls[:40],
    }


# ---------------- FEED INGESTION ----------------

def clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def fetch_recent_articles(history: dict) -> List[dict]:
    now_utc = datetime.now(timezone.utc)
    articles = []
    seen_urls_this_run = set()

    for source, (tier, url) in FEEDS.items():
        # Tier-1 CTI research blogs publish less often than news sites, so look back 72h for Tier-1 vs 36h for Tier-2
        lookback_hours = 72 if tier == "tier1" else 36
        max_per_feed = 3 if tier == "tier1" else 4
        cutoff = now_utc - timedelta(hours=lookback_hours)

        try:
            feed = feedparser.parse(url, agent="Mozilla/5.0 (compatible; ThreatIntelBot/2.0)")
        except Exception as e:
            print(f"[WARN] Feed failed ({source}): {e}")
            continue

        count = 0
        for entry in feed.entries:
            if count >= max_per_feed:
                break

            link = (entry.get("link") or "").strip()
            title = (entry.get("title") or "Untitled").strip()
            if not link or link in seen_urls_this_run:
                continue

            published = entry.get("published_parsed") or entry.get("updated_parsed")
            if published:
                pub_dt = datetime.fromtimestamp(mktime(published), tz=timezone.utc)
                if pub_dt < cutoff:
                    continue

            candidate = {"source": source, "tier": tier, "title": title, "link": link}
            if is_already_covered(candidate, history):
                continue

            rss_summary = clean_html(entry.get("summary", ""))
            full_text = None
            try:
                downloaded = trafilatura.fetch_url(link)
                if downloaded:
                    full_text = trafilatura.extract(
                        downloaded, include_tables=True, favor_recall=True
                    )
            except Exception:
                full_text = None

            body_full = full_text or rss_summary
            raw_iocs = extract_raw_iocs(body_full)

            # Keep start (narrative + attack chain + payload) AND tail (IOCs + mitigations)
            if len(body_full) > 14000:
                excerpt = body_full[:10000] + "\n\n[...MIDDLE TRUNCATED...]\n\n" + body_full[-4000:]
            else:
                excerpt = body_full

            articles.append({
                "source": source,
                "tier": tier,
                "title": title,
                "link": link,
                "rss_summary": rss_summary[:600],
                "content": excerpt,
                "raw_iocs": raw_iocs,
            })
            seen_urls_this_run.add(link)
            count += 1

    return articles


# ---------------- GEMINI API HELPER ----------------

def call_gemini_json(client: genai.Client, prompt: str, schema_cls: type[BaseModel]) -> BaseModel:
    last_err = None
    for attempt in range(3):
        try:
            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config={
                    "response_mime_type": "application/json",
                    "response_json_schema": schema_cls.model_json_schema(),
                },
            )
            raw_json = (response.text or "").strip()
            raw_json = re.sub(r"^```(?:json)?\s*", "", raw_json)
            raw_json = re.sub(r"\s*```$", "", raw_json)
            return schema_cls.model_validate_json(raw_json)
        except Exception as e:
            last_err = e
            wait_sec = 15 * (attempt + 1)
            print(f"[WARN] Gemini attempt {attempt + 1} failed ({e}). Retrying in {wait_sec}s...")
            time.sleep(wait_sec)
    raise RuntimeError(f"Gemini failed after retries: {last_err}")


# ---------------- PASS 1: DEDUPLICATE & PRIORITIZE ----------------

def triage_and_cluster(client: genai.Client, articles: List[dict], history: dict) -> TriageResult:
    recent_titles = [e.get("canonical_title", "") for e in history.get("entries", [])[-30:]]
    recent_cves = sorted(set(c for e in history.get("entries", [])[-30:] for c in e.get("cves", [])))

    catalog = []
    for idx, a in enumerate(articles):
        ioc_counts = {k: len(v) for k, v in a["raw_iocs"].items() if v}
        catalog.append(
            f"[{idx}] ({a['tier'].upper()} | {a['source']}) {a['title']}\n"
            f"URL: {a['link']}\n"
            f"Detected IOC counts: {ioc_counts}\n"
            f"Snippet: {a['rss_summary'][:350]}"
        )

    prompt = f"""
You are a Lead Cyber Threat Intelligence (CTI) Analyst preparing a technical threat hunting briefing for a SOC & EDR team.

Review the {len(articles)} collected articles below and perform strict deduplication and prioritization:
1. MERGE DUPLICATES: If multiple articles from different websites cover the SAME malware campaign, vulnerability/CVE, or threat actor operation, group ALL their indices into ONE `ClusteredTopic`. Never output two topics about the same incident or CVE.
2. AVOID PAST DUPLICATES: Do NOT select stories already covered in recent days:
   - Previously covered titles: {recent_titles}
   - Previously covered CVEs: {recent_cves}
3. FILTER OUT LOW-VALUE FLUFF: Exclude awards, Gartner rankings, marketing announcements, podcasts, prison sentencings without new technical TTPs, and generic data breach PR notices unless they include active exploitation or actionable technical indicators.
4. PRIORITIZE TECHNICAL DEPTH: Favor active malware campaigns, exploit chains, ransomware/infostealer operations, cloud/identity attacks, and critical CVEs—especially Tier-1 research reports with attack chains, payloads, and IOCs.
5. Select at most {MAX_STORIES_PER_BRIEF} unique, high-impact topics ordered from most critical to least critical.

ARTICLES:
{chr(10).join(catalog)}
"""
    return call_gemini_json(client, prompt, TriageResult)


# ---------------- PASS 2: DEEP-DIVE TECHNICAL ANALYSIS ----------------

def analyze_single_topic(
    client: genai.Client, topic: ClusteredTopic, cluster_articles: List[dict]
) -> DetailedThreatAdvisory:
    # Merge all regex-extracted IOCs across all articles in the cluster
    merged_raw_iocs = {
        "cves": sorted(set(x for a in cluster_articles for x in a["raw_iocs"]["cves"])),
        "sha256": sorted(set(x for a in cluster_articles for x in a["raw_iocs"]["sha256"])),
        "sha1_md5": sorted(set(x for a in cluster_articles for x in a["raw_iocs"]["sha1_md5"])),
        "ips": sorted(set(x for a in cluster_articles for x in a["raw_iocs"]["ips"])),
        "defanged_domains_urls": sorted(
            set(x for a in cluster_articles for x in a["raw_iocs"]["defanged_domains_urls"])
        ),
    }

    combined_sources = "\n\n====================\n\n".join(
        f"SOURCE: {a['source']}\nTITLE: {a['title']}\nURL: {a['link']}\nFULL CONTENT:\n{a['content']}"
        for a in cluster_articles
    )

    prompt = f"""
You are a Senior Threat Intelligence & Detection Engineer preparing a comprehensive technical briefing for an enterprise SOC / Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel team session.

Analyze the clustered source report(s) below about "{topic.canonical_title}" and generate a thorough, presentation-ready advisory:

1. ATTACK CHAIN (ALL STAGES):
   Break down the full intrusion lifecycle stage-by-stage in chronological order (e.g., Stage 1: Initial Access, Stage 2: Execution, Stage 3: Persistence, Stage 4: Privilege Escalation / Defense Evasion, Stage 5: Credential Access / Discovery, Stage 6: Command & Control / Exfiltration / Impact). Include only stages supported by the source material or standard documented mechanics of the cited CVE/malware, and note exact commands, abused LOLBins, scripts, or file artifacts observed at each stage.

2. MAIN PAYLOAD ANALYSIS:
   Provide a clear, detailed technical breakdown of the core payload, exploit, or malware family—how it is delivered, decoded/executed, what capabilities it has, and how it evades detection.

3. MITRE ATT&CK MAPPING:
   List every relevant MITRE ATT&CK technique with accurate Tactic, Technique/Sub-Technique ID (e.g., T1059.001), official Technique Name, and the exact observed procedure from this campaign.

4. INDICATORS OF COMPROMISE (IOCs) — CRITICAL ACCURACY RULE:
   Extract ALL genuine malicious IOCs mentioned in the source text and verified against the regex-extracted candidates below.
   - ALWAYS defang IPs, domains, and URLs (e.g., `185[.]220[.]101[.]4`, `hxxps://evil[.]example/drop.ps1`).
   - Do NOT include benign security blog URLs (like bleepingcomputer.com, microsoft.com, github.com advisories unless a specific malicious GitHub repo/URL is an attacker payload host).
   - NEVER invent or hallucinate hashes, IPs, or domains. If a category has no public IOCs disclosed in the source articles, return an empty list for that category.

5. MULTIPLE KQL HUNTING QUERIES (MDE & MICROSOFT SENTINEL):
   Provide 3 to 4 distinct, realistic, production-ready KQL queries covering different detection layers relevant to this threat (do not just give 1 generic query):
   - Query 1: Process / Command-Line / Payload Execution hunt (`DeviceProcessEvents`)
   - Query 2: Network / C2 / DNS / IOC Sweep (`DeviceNetworkEvents` or `DnsEvents`)
   - Query 3: File Drop / Persistence / Registry or Exploit Artifact hunt (`DeviceFileEvents` or `DeviceRegistryEvents`)
   - Query 4 (when relevant): Identity / Cloud / Email / Vulnerability hunt (`SigninLogs`, `AuditLogs`, `EmailEvents`, `DeviceTvmSoftwareVulnerabilities`)
   Use real Microsoft Defender XDR / Sentinel table names and column names. If specific IOCs exist, incorporate them into an IOC sweep query; also include behavior-based hunts so the team can catch variants even if IOCs change.

6. DETECTION & MITIGATION TAKEAWAYS:
   Provide 4-6 concise, actionable hardening, patching, or detection-engineering takeaways for the team session.

REGEX-EXTRACTED CANDIDATE IOCs FROM FULL ARTICLE TEXT:
{json.dumps(merged_raw_iocs, indent=2)}

SOURCE ARTICLES:
{combined_sources}
"""
    advisory = call_gemini_json(client, prompt, DetailedThreatAdvisory)
    # Ensure source links are preserved cleanly
    advisory.sources = [f"{a['source']} — {a['link']}" for a in cluster_articles]
    return advisory


# ---------------- MASTER IOC SWEEP BUILDER ----------------

def build_master_ioc_kql(advisories: List[DetailedThreatAdvisory]) -> Tuple[dict, str]:
    all_sha256 = sorted(set(h.strip() for adv in advisories for h in adv.iocs.sha256_hashes if h.strip()))
    all_ips = sorted(set(refang(ip) for adv in advisories for ip in adv.iocs.ip_addresses if ip.strip()))
    all_domains = sorted(
        set(
            refang(d).replace("https://", "").replace("http://", "").split("/")[0]
            for adv in advisories
            for d in adv.iocs.domains_and_urls
            if d.strip()
        )
    )
    all_cves = sorted(set(c.upper().strip() for adv in advisories for c in adv.iocs.cves if c.strip()))

    summary = {
        "sha256": all_sha256,
        "ips": [defang(ip) for ip in all_ips],
        "domains": [defang(d) for d in all_domains],
        "cves": all_cves,
    }

    lines = ["// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR / Sentinel)"]
    if all_sha256:
        hash_list = ", ".join(f'"{h}"' for h in all_sha256[:50])
        lines.extend([
            f"let MaliciousSHA256 = dynamic([{hash_list}]);",
            "union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents",
            "| where Timestamp > ago(30d)",
            "| where SHA256 in~ (MaliciousSHA256)",
            "| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessCommandLine;",
            "",
        ])
    if all_ips or all_domains:
        ip_list = ", ".join(f'"{ip}"' for ip in all_ips[:50])
        dom_list = ", ".join(f'"{d}"' for d in all_domains[:50])
        lines.extend([
            f"let MaliciousIPs = dynamic([{ip_list}]);",
            f"let MaliciousDomains = dynamic([{dom_list}]);",
            "DeviceNetworkEvents",
            "| where Timestamp > ago(30d)",
            "| where RemoteIP in (MaliciousIPs) or RemoteUrl has_any (MaliciousDomains)",
            "| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;",
            "",
        ])
    if all_cves:
        cve_list = ", ".join(f'"{c}"' for c in all_cves[:50])
        lines.extend([
            f"let TrackedCVEs = dynamic([{cve_list}]);",
            "DeviceTvmSoftwareVulnerabilities",
            "| where CveId in~ (TrackedCVEs)",
            "| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;",
        ])

    if len(lines) == 1:
        lines.append("// No raw hashes, IPs, domains, or CVEs were publicly disclosed in today's sources; use the behavioral KQL hunts above.")

    return summary, "\n".join(lines)


# ---------------- DOCX FORMATTING HELPERS ----------------

def shade_cell(cell, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill_hex)
    tc_pr.append(shd)


def add_code_block(doc: Document, code_text: str) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.cell(0, 0)
    shade_cell(cell, "F4F6F9")
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    run = p.add_run(code_text.strip())
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)
    run.font.color.rgb = RGBColor(0x1B, 0x26, 0x3B)


def add_styled_table(doc: Document, headers: List[str], rows: List[List[str]]) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    hdr_cells = table.rows[0].cells
    for i, header in enumerate(headers):
        shade_cell(hdr_cells[i], "1F3A5F")
        p = hdr_cells[i].paragraphs[0]
        run = p.add_run(header)
        run.bold = True
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    for r_idx, row_vals in enumerate(rows, start=1):
        row_cells = table.rows[r_idx].cells
        bg = "FFFFFF" if r_idx % 2 == 1 else "F8FAFC"
        for c_idx, val in enumerate(row_vals):
            shade_cell(row_cells[c_idx], bg)
            p = row_cells[c_idx].paragraphs[0]
            run = p.add_run(val or "-")
            run.font.size = Pt(8.5)


# ---------------- SAVE DOCX + MARKDOWN ----------------

def save_outputs(
    overview: str, advisories: List[DetailedThreatAdvisory]
) -> Tuple[str, str]:
    os.makedirs("reports", exist_ok=True)
    today = datetime.now(IST).strftime("%Y-%m-%d")
    docx_path = f"reports/Threat_Brief_{today}.docx"
    md_path = f"reports/Threat_Brief_{today}.md"

    master_iocs, master_kql = build_master_ioc_kql(advisories)

    # ===== 1. WORD DOCUMENT (.docx) =====
    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.65)
        section.bottom_margin = Inches(0.65)
        section.left_margin = Inches(0.65)
        section.right_margin = Inches(0.65)

    doc.add_heading(f"Cyber Threat Intelligence & Hunting Briefing — {today}", level=0)
    doc.add_heading("Executive Overview", level=1)
    doc.add_paragraph(overview)

    # At-a-glance summary table
    summary_rows = [
        [
            str(i),
            adv.severity.upper(),
            adv.headline,
            adv.threat_actor_or_family,
            ", ".join(adv.iocs.cves) if adv.iocs.cves else "-",
        ]
        for i, adv in enumerate(advisories, start=1)
    ]
    add_styled_table(
        doc,
        ["#", "Severity", "Threat Advisory", "Actor / Family", "CVEs"],
        summary_rows,
    )

    for idx, adv in enumerate(advisories, start=1):
        doc.add_page_break()
        doc.add_heading(f"{idx}. [{adv.severity.upper()}] {adv.headline}", level=1)

        meta = doc.add_paragraph()
        meta.add_run("Threat Actor / Malware Family: ").bold = True
        meta.add_run(f"{adv.threat_actor_or_family}\n")
        meta.add_run("Affected Platforms: ").bold = True
        meta.add_run(", ".join(adv.affected_platforms) or "Not specified")

        doc.add_heading("Executive Summary", level=2)
        doc.add_paragraph(adv.executive_summary)

        doc.add_heading("Attack Chain Breakdown (All Stages)", level=2)
        chain_rows = [
            [s.stage, s.tactic, s.technical_details, s.commands_or_artifacts]
            for s in adv.attack_chain
        ]
        if chain_rows:
            add_styled_table(
                doc,
                ["Stage", "Tactic", "Technical Behavior", "Commands / Artifacts"],
                chain_rows,
            )

        doc.add_heading("Main Payload & Technical Analysis", level=2)
        doc.add_paragraph(adv.main_payload_analysis)

        doc.add_heading("MITRE ATT&CK Mapping", level=2)
        mitre_rows = [
            [m.tactic, m.technique_id, m.technique_name, m.observed_procedure]
            for m in adv.mitre_attack_mapping
        ]
        if mitre_rows:
            add_styled_table(
                doc,
                ["Tactic", "Technique ID", "Technique Name", "Observed Procedure"],
                mitre_rows,
            )

        doc.add_heading("Indicators of Compromise (IOCs)", level=2)
        ioc_rows = [
            ["CVEs", ", ".join(adv.iocs.cves) or "None disclosed in public source"],
            ["SHA-256 Hashes", "\n".join(adv.iocs.sha256_hashes) or "None disclosed in public source"],
            ["SHA-1 / MD5 Hashes", "\n".join(adv.iocs.sha1_md5_hashes) or "None disclosed in public source"],
            ["IP Addresses (Defanged)", "\n".join(adv.iocs.ip_addresses) or "None disclosed in public source"],
            ["Domains & URLs (Defanged)", "\n".join(adv.iocs.domains_and_urls) or "None disclosed in public source"],
            ["File Paths / Registry Keys", "\n".join(adv.iocs.file_paths_and_registry) or "None disclosed in public source"],
        ]
        add_styled_table(doc, ["IOC Category", "Observed Indicators"], ioc_rows)

        doc.add_heading("KQL Hunting Queries (MDE & Microsoft Sentinel)", level=2)
        for q_idx, q in enumerate(adv.hunting_queries, start=1):
            qp = doc.add_paragraph()
            qp.add_run(f"Hunt {q_idx}: {q.title} ").bold = True
            qp.add_run(f"({q.target_table}) — {q.purpose}")
            add_code_block(doc, q.kql)

        doc.add_heading("Detection & Mitigation Takeaways", level=2)
        for tip in adv.detection_and_mitigation:
            doc.add_paragraph(tip, style="List Bullet")

        doc.add_heading("References", level=2)
        for src in adv.sources:
            doc.add_paragraph(src, style="List Bullet")

    # Master Appendix
    doc.add_page_break()
    doc.add_heading("Appendix: Consolidated IOC Sweep & Master Hunting Query", level=1)
    doc.add_paragraph(
        "Run this consolidated KQL query across Microsoft Defender XDR / Microsoft Sentinel to sweep for all public hashes, IPs, domains, and CVEs collected in today's briefing."
    )
    add_code_block(doc, master_kql)
    doc.save(docx_path)

    # ===== 2. MARKDOWN REPORT (.md) =====
    md = [
        f"# Cyber Threat Intelligence & Hunting Briefing — {today}",
        "",
        "## Executive Overview",
        overview,
        "",
        "| # | Severity | Threat Advisory | Actor / Family | CVEs |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for i, adv in enumerate(advisories, start=1):
        cves_str = ", ".join(adv.iocs.cves) if adv.iocs.cves else "-"
        md.append(f"| {i} | **{adv.severity.upper()}** | {adv.headline} | {adv.threat_actor_or_family} | {cves_str} |")
    md.append("")

    for idx, adv in enumerate(advisories, start=1):
        md.extend([
            "---",
            f"## {idx}. [{adv.severity.upper()}] {adv.headline}",
            f"- **Threat Actor / Malware Family:** {adv.threat_actor_or_family}",
            f"- **Affected Platforms:** {', '.join(adv.affected_platforms) or 'Not specified'}",
            "",
            "### Executive Summary",
            adv.executive_summary,
            "",
            "### Attack Chain Breakdown (All Stages)",
            "| Stage | Tactic | Technical Behavior | Commands / Artifacts |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in adv.attack_chain:
            md.append(
                f"| {s.stage} | {s.tactic} | {s.technical_details.replace('|', '/')} | {s.commands_or_artifacts.replace('|', '/')} |"
            )

        md.extend([
            "",
            "### Main Payload & Technical Analysis",
            adv.main_payload_analysis,
            "",
            "### MITRE ATT&CK Mapping",
            "| Tactic | Technique ID | Technique Name | Observed Procedure |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for m in adv.mitre_attack_mapping:
            md.append(
                f"| {m.tactic} | `{m.technique_id}` | {m.technique_name} | {m.observed_procedure.replace('|', '/')} |"
            )

        md.extend([
            "",
            "### Indicators of Compromise (IOCs)",
            f"- **CVEs:** {', '.join(adv.iocs.cves) or 'None disclosed in public source'}",
            f"- **SHA-256 Hashes:** {', '.join(f'`{x}`' for x in adv.iocs.sha256_hashes) or 'None disclosed in public source'}",
            f"- **SHA-1 / MD5 Hashes:** {', '.join(f'`{x}`' for x in adv.iocs.sha1_md5_hashes) or 'None disclosed in public source'}",
            f"- **IP Addresses (Defanged):** {', '.join(f'`{x}`' for x in adv.iocs.ip_addresses) or 'None disclosed in public source'}",
            f"- **Domains & URLs (Defanged):** {', '.join(f'`{x}`' for x in adv.iocs.domains_and_urls) or 'None disclosed in public source'}",
            f"- **File Paths / Registry Keys:** {', '.join(f'`{x}`' for x in adv.iocs.file_paths_and_registry) or 'None disclosed in public source'}",
            "",
            "### KQL Hunting Queries (MDE & Microsoft Sentinel)",
        ])
        for q_idx, q in enumerate(adv.hunting_queries, start=1):
            md.extend([
                f"**Hunt {q_idx}: {q.title}** (`{q.target_table}`) — {q.purpose}",
                "```kql",
                q.kql.strip(),
                "```",
                "",
            ])

        md.append("### Detection & Mitigation Takeaways")
        for tip in adv.detection_and_mitigation:
            md.append(f"- {tip}")
        md.append("")
        md.append("### References")
        for src in adv.sources:
            md.append(f"- {src}")
        md.append("")

    md.extend([
        "---",
        "## Appendix: Consolidated Master IOC Sweep Query",
        f"- **Total Public SHA-256:** {len(master_iocs['sha256'])} | **IPs:** {len(master_iocs['ips'])} | **Domains:** {len(master_iocs['domains'])} | **CVEs:** {len(master_iocs['cves'])}",
        "",
        "```kql",
        master_kql,
        "```",
        "",
    ])

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    return docx_path, md_path


# ---------------- MAIN ----------------

if __name__ == "__main__":
    print("Loading 14-day deduplication history...")
    history = load_seen_history(retention_days=14)

    print(f"Fetching latest threat intel across {len(FEEDS)} sources...")
    articles = fetch_recent_articles(history)
    print(f"Collected {len(articles)} fresh, unseen articles.")

    if not articles:
        print("No new unseen articles found since the last briefing. Exiting cleanly.")
        raise SystemExit(0)

    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

    print("Pass 1: Deduplicating, clustering, and ranking actionable threats...")
    triage = triage_and_cluster(client, articles, history)
    selected = triage.selected_topics[:MAX_STORIES_PER_BRIEF]
    print(f"Selected {len(selected)} unique high-impact topics for deep-dive analysis.")

    advisories: List[DetailedThreatAdvisory] = []
    now_iso = datetime.now(timezone.utc).isoformat()

    for idx, topic in enumerate(selected, start=1):
        valid_indices = [i for i in topic.article_indices if 0 <= i < len(articles)]
        if not valid_indices:
            continue
        cluster_arts = [articles[i] for i in valid_indices]
        print(f"Pass 2 ({idx}/{len(selected)}): Deep-diving '{topic.canonical_title}' ({len(cluster_arts)} source(s))...")
        advisory = analyze_single_topic(client, topic, cluster_arts)
        advisories.append(advisory)

        # Record in cross-day deduplication history
        history["entries"].append({
            "seen_at": now_iso,
            "canonical_title": advisory.headline,
            "normalized_title": normalize_title(advisory.headline),
            "url_hashes": [url_hash(a["link"]) for a in cluster_arts],
            "cves": sorted(set(topic.primary_cves + advisory.iocs.cves)),
        })

        # Gentle pause to stay safely inside free-tier RPM limits
        if idx < len(selected):
            time.sleep(5)

    if not advisories:
        print("No actionable advisories produced. Exiting cleanly.")
        raise SystemExit(0)

    docx_file, md_file = save_outputs(triage.executive_overview, advisories)
    save_seen_history(history)
    print(f"Done! Generated {len(advisories)} deep-dive advisories -> {docx_file} and {md_file}")

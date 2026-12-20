from __future__ import annotations

import base64
import csv
import hashlib
import html
import io
import json
import os
import re
import socket
import time
from datetime import datetime, timedelta, timezone
from time import mktime
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin

import feedparser
import requests
import trafilatura
from bs4 import BeautifulSoup
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from google import genai
from PIL import Image
from pydantic import BaseModel, Field

socket.setdefaulttimeout(15)

IST = timezone(timedelta(hours=5, minutes=30))
MODEL_NAME = "gemini-3.5-flash-lite"
SEEN_HISTORY_PATH = "reports/seen_stories.json"
TMP_IMG_DIR = "/tmp/threat_brief_imgs"
MAX_STORIES_PER_BRIEF = 5

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
HTTP_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; ThreatIntelAgent/3.0)"}

FEEDS = {
    # Tier-1 Primary CTI Research (attack chains, payloads, diagrams, IOCs)
    "Microsoft Security Blog": ("tier1", "https://www.microsoft.com/en-us/security/blog/feed/"),
    "Google Cloud Threat Intel": ("tier1", "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"),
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

GENERIC_OS_BINARIES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "bash", "sh", "zsh", "python",
    "python.exe", "python3", "curl", "wget", "rundll32.exe", "mshta.exe",
    "svchost.exe", "explorer.exe", "wscript.exe", "cscript.exe", "regsvr32.exe",
    "certutil.exe", "bitsadmin.exe", "schtasks.exe", "msiexec.exe", "notepad.exe",
}

IMAGE_SKIP_KEYWORDS = (
    "logo", "avatar", "author", "icon", "badge", "banner-ad", "sponsor",
    "gravatar", "profile", "share", "social", "newsletter", "subscribe",
    "pixel", "tracker", "button", "emoji", "favicon", "widget", "promo",
    "headshot", "thumbnail-small", "1x1", "placeholder",
)

IMAGE_TECH_KEYWORDS = (
    "attack", "chain", "flow", "diagram", "kill", "payload", "code", "script",
    "powershell", "deobfuscat", "process", "tree", "malware", "shell", "c2",
    "exploit", "wireshark", "ida", "ghidra", "terminal", "console", "command",
    "config", "network", "architecture", "figure", "fig", "chart", "screenshot",
)


# ---------------- SCHEMAS ----------------

class ClusteredTopic(BaseModel):
    canonical_title: str
    article_indices: List[int]
    severity: str  # Critical, High, Medium, Low
    primary_cves: List[str] = Field(default_factory=list)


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
    sha1_hashes: List[str] = Field(default_factory=list)
    md5_hashes: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    domains_and_urls: List[str] = Field(default_factory=list)
    file_paths_and_registry: List[str] = Field(default_factory=list)
    cves: List[str] = Field(default_factory=list)


class HuntingQuery(BaseModel):
    title: str
    platform: str  # MDE or Sentinel
    target_table: str
    purpose: str
    kql: str
    triage_note: str


class DetailedThreatAdvisory(BaseModel):
    headline: str
    severity: str  # Critical, High, Medium, Low
    action_priority: str  # EMERGENCY PATCH, BLOCK IOCs & HUNT, PROACTIVE HUNT, MONITOR
    threat_actor_or_family: str
    affected_platforms: List[str]
    executive_summary: str
    attack_chain: List[AttackChainStage]
    main_payload_analysis: str
    key_code_snippet: str = ""
    mitre_attack_mapping: List[MitreMapping]
    iocs: IocCollection
    hunting_queries: List[HuntingQuery]
    detection_and_mitigation: List[str]
    sources: List[str] = Field(default_factory=list)


# ---------------- DEDUP & IOC UTILITIES ----------------

def normalize_title(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def url_hash(url: str) -> str:
    return hashlib.sha256((url or "").strip().lower().encode("utf-8")).hexdigest()[:16]


def load_seen_history(retention_days: int = 14) -> dict:
    if os.environ.get("IGNORE_HISTORY", "false").lower() == "true":
        print("[INFO] IGNORE_HISTORY=true — bypassing seen_stories.json for this run.")
        return {"entries": []}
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
            if datetime.fromisoformat(entry["seen_at"]) >= cutoff:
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
    art_words = {w for w in normalize_title(article["title"]).split() if len(w) > 3}
    for entry in history.get("entries", []):
        if u_hash in entry.get("url_hashes", []):
            return True
        prev_words = {w for w in entry.get("normalized_title", "").split() if len(w) > 3}
        if art_words and prev_words:
            overlap = len(art_words & prev_words) / max(len(art_words), len(prev_words))
            if overlap >= 0.72:
                return True
    return False


PRIVATE_IP_PREFIXES = ("10.", "127.", "0.", "192.168.", "169.254.", "224.", "255.")


def refang(indicator: str) -> str:
    s = (indicator or "").strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    return s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")


def defang(indicator: str) -> str:
    clean = refang(indicator)
    clean = re.sub(r"^https://", "hxxps://", clean, flags=re.IGNORECASE)
    clean = re.sub(r"^http://", "hxxp://", clean, flags=re.IGNORECASE)
    return clean.replace(".", "[.]")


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
    if clean in {"1.1.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4", "0.0.0.0"}:
        return False
    return True


def extract_raw_iocs(full_text: str) -> dict:
    if not full_text:
        return {"cves": [], "sha256": [], "sha1": [], "md5": [], "ips": [], "defanged_domains_urls": []}

    cves = sorted({c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", full_text, flags=re.IGNORECASE)})
    sha256 = sorted(set(re.findall(r"\b[a-fA-F0-9]{64}\b", full_text)))
    sha256_blob = " ".join(sha256).lower()

    sha1 = sorted({h for h in re.findall(r"\b[a-fA-F0-9]{40}\b", full_text) if h.lower() not in sha256_blob})
    sha_blob = sha256_blob + " " + " ".join(sha1).lower()
    md5 = sorted({h for h in re.findall(r"\b[a-fA-F0-9]{32}\b", full_text) if h.lower() not in sha_blob})

    ip_pattern = r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)){3}\d{1,3}\b"
    ips = sorted({defang(ip) for ip in re.findall(ip_pattern, full_text) if is_valid_public_ip(ip)})

    defanged_urls = re.findall(r"\bhxxps?://[^\s<>'\"\\)]+", full_text, flags=re.IGNORECASE)
    defanged_domains = re.findall(r"\b(?:[a-zA-Z0-9-]+\[\.\])+[a-zA-Z]{2,10}(?:/[^\s<>'\"\\)]*)?", full_text)
    domains_urls = sorted({defang(d.rstrip(".,;:")) for d in (defanged_urls + defanged_domains)})

    return {
        "cves": cves[:25],
        "sha256": sha256[:40],
        "sha1": sha1[:30],
        "md5": md5[:30],
        "ips": ips[:30],
        "defanged_domains_urls": domains_urls[:40],
    }


def sanitize_advisory(adv: DetailedThreatAdvisory) -> DetailedThreatAdvisory:
    # Clean & fully defang IOCs, remove generic OS binaries
    adv.iocs.cves = sorted({c.upper().strip() for c in adv.iocs.cves if re.match(r"^CVE-\d{4}-\d{4,7}$", c.strip(), re.I)})
    adv.iocs.sha256_hashes = sorted({h.lower().strip() for h in adv.iocs.sha256_hashes if re.match(r"^[a-fA-F0-9]{64}$", h.strip())})
    adv.iocs.sha1_hashes = sorted({h.lower().strip() for h in adv.iocs.sha1_hashes if re.match(r"^[a-fA-F0-9]{40}$", h.strip())})
    adv.iocs.md5_hashes = sorted({h.lower().strip() for h in adv.iocs.md5_hashes if re.match(r"^[a-fA-F0-9]{32}$", h.strip())})
    adv.iocs.ip_addresses = sorted({defang(ip) for ip in adv.iocs.ip_addresses if is_valid_public_ip(ip)})
    adv.iocs.domains_and_urls = sorted({defang(d) for d in adv.iocs.domains_and_urls if d.strip() and "." in refang(d)})
    adv.iocs.file_paths_and_registry = [
        p.strip()
        for p in adv.iocs.file_paths_and_registry
        if p.strip() and p.strip().lower() not in GENERIC_OS_BINARIES
    ]

    # Validate MITRE IDs & catch common known wrong IDs
    valid_mitre = []
    for m in adv.mitre_attack_mapping:
        tid = m.technique_id.strip().upper()
        if tid == "T1685" and "disable" in (m.technique_name + m.observed_procedure).lower():
            tid = "T1562.001"
        if re.match(r"^T\d{4}(\.\d{3})?$", tid):
            m.technique_id = tid
            valid_mitre.append(m)
    adv.mitre_attack_mapping = valid_mitre

    # Sanitize & format every KQL query onto readable multi-line blocks
    for q in adv.hunting_queries:
        q.kql = format_and_sanitize_kql(q.kql)

    return adv


def format_and_sanitize_kql(raw_kql: str) -> str:
    kql = (raw_kql or "").strip()
    # Fix recurring LLM column/table slips
    replacements = [
        (r"\bActorFileName\b", "InitiatingProcessFileName"),
        (r'"ListeningConnection"', '"ListeningConnectionCreated"'),
        (r"\bDeviceLogFiles\b", "Syslog"),
        (r"\bLogContent\b", "SyslogMessage"),
        (r"\bInitiator\s*=\s*Actor\b", "InitiatedBy"),
        (r'"Set Sita Collection Admin"', '"Set Site Collection Admin"'),
        (r"(?<!Process)(?<!InitiatingProcess)\bCommandLine\b", "ProcessCommandLine"),
    ]
    for pattern, repl in replacements:
        kql = re.sub(pattern, repl, kql)

    # Split single-line KQL cleanly on top-level `|` operators outside quotes
    out = []
    in_single = False
    in_double = False
    i = 0
    while i < len(kql):
        ch = kql[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double

        if ch == "|" and not in_single and not in_double:
            # Avoid double newlines if already at start of line
            prefix = "".join(out).rstrip(" \t")
            if prefix and not prefix.endswith("\n"):
                out = list(prefix)
                out.append("\n| ")
            else:
                out.append("| ")
            i += 1
            while i < len(kql) and kql[i] == " ":
                i += 1
            continue

        out.append(ch)
        i += 1

    cleaned = "\n".join(line.rstrip() for line in "".join(out).splitlines() if line.strip())
    return cleaned


# ---------------- LIVE CVE ENRICHMENT (CISA KEV + FIRST EPSS) ----------------

def fetch_cisa_kev() -> Dict[str, dict]:
    try:
        r = requests.get(CISA_KEV_URL, headers=HTTP_HEADERS, timeout=15)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities", [])
        return {
            v["cveID"].upper(): {
                "due_date": v.get("dueDate", ""),
                "date_added": v.get("dateAdded", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
            }
            for v in vulns
            if v.get("cveID")
        }
    except Exception as e:
        print(f"[WARN] CISA KEV lookup skipped: {e}")
        return {}


def fetch_epss_scores(cves: List[str]) -> Dict[str, dict]:
    scores: Dict[str, dict] = {}
    unique_cves = sorted({c.upper() for c in cves if c})
    if not unique_cves:
        return scores

    # Chunk to stay safely under FIRST API's 2,000-character query limit
    for i in range(0, len(unique_cves), 40):
        chunk = ",".join(unique_cves[i : i + 40])
        try:
            r = requests.get(FIRST_EPSS_URL, params={"cve": chunk}, headers=HTTP_HEADERS, timeout=15)
            r.raise_for_status()
            for item in r.json().get("data", []):
                cve_id = item.get("cve", "").upper()
                if cve_id:
                    scores[cve_id] = {
                        "epss": float(item.get("epss", 0.0)),
                        "percentile": float(item.get("percentile", 0.0)),
                    }
        except Exception as e:
            print(f"[WARN] FIRST EPSS lookup skipped for chunk: {e}")
    return scores


def format_cve_badge_text(cve: str, kev_map: Dict[str, dict], epss_map: Dict[str, dict]) -> str:
    tags = []
    if cve in kev_map:
        due = kev_map[cve].get("due_date", "")
        ransom = kev_map[cve].get("ransomware", "")
        kev_str = f"CISA KEV (Due {due})" if due else "CISA KEV"
        if ransom.lower() == "known":
            kev_str += " | Ransomware"
        tags.append(kev_str)
    if cve in epss_map:
        pct = epss_map[cve]["epss"] * 100.0
        perc = epss_map[cve]["percentile"] * 100.0
        tags.append(f"EPSS {pct:.1f}% (P{perc:.0f})")
    return f"{cve} [{' | '.join(tags)}]" if tags else cve


# ---------------- ARTICLE SCREENSHOT & CODE SNIPPET EXTRACTOR ----------------

def extract_article_media(article_url: str, raw_html: str) -> Tuple[List[dict], List[str]]:
    """Extracts candidate technical image URLs + <pre> code blocks from article HTML."""
    if not raw_html:
        return [], []

    soup = BeautifulSoup(raw_html, "html.parser")
    container = soup.find("article") or soup.find("main") or soup.body
    if not container:
        return [], []

    # 1. Extract real <pre> code snippets (payloads, commands, configs)
    code_snippets = []
    for pre in container.find_all("pre"):
        txt = pre.get_text("\n", strip=True)
        if 30 <= len(txt) <= 1500:
            code_snippets.append(txt)
        if len(code_snippets) >= 3:
            break

    # 2. Collect candidate technical images
    candidates = []
    seen_srcs = set()
    for img in container.find_all("img"):
        src = (
            img.get("data-src")
            or img.get("data-lazy-src")
            or img.get("data-original")
            or img.get("src")
            or ""
        ).strip()
        if not src or src.startswith("data:"):
            continue

        full_url = urljoin(article_url, src)
        lower_url = full_url.lower()
        if full_url in seen_srcs:
            continue
        if any(ext in lower_url.split("?")[0] for ext in (".svg", ".gif", ".ico")):
            continue

        alt = (img.get("alt") or "").strip()
        figcaption = ""
        fig_parent = img.find_parent("figure")
        if fig_parent and fig_parent.find("figcaption"):
            figcaption = fig_parent.find("figcaption").get_text(" ", strip=True)

        meta_blob = f"{lower_url} {alt.lower()} {figcaption.lower()}"
        if any(bad in meta_blob for bad in IMAGE_SKIP_KEYWORDS):
            continue

        # Prioritize technical diagrams / code screenshots
        tech_score = sum(1 for kw in IMAGE_TECH_KEYWORDS if kw in meta_blob)
        caption = figcaption or alt or "Technical visual from source advisory"
        candidates.append({
            "url": full_url,
            "caption": caption[:140],
            "score": tech_score,
        })
        seen_srcs.add(full_url)

    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[:6], code_snippets


def download_verified_images(
    cluster_articles: List[dict], topic_idx: int, max_images: int = 2
) -> List[dict]:
    """Downloads up to `max_images` high-res technical screenshots as optimized PNGs."""
    os.makedirs(TMP_IMG_DIR, exist_ok=True)
    saved = []
    seen_hashes = set()

    # Gather candidates across all articles in the cluster, keeping highest tech score first
    all_candidates = []
    for art in cluster_articles:
        for cand in art.get("image_candidates", []):
            all_candidates.append({**cand, "source": art["source"]})
    all_candidates.sort(key=lambda x: x["score"], reverse=True)

    for cand in all_candidates:
        if len(saved) >= max_images:
            break
        try:
            resp = requests.get(cand["url"], headers=HTTP_HEADERS, timeout=10, stream=True)
            if resp.status_code != 200:
                continue
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if "image" not in content_type or "svg" in content_type or "gif" in content_type:
                continue
            raw_bytes = resp.content
            if len(raw_bytes) < 12_000 or len(raw_bytes) > 5_000_000:
                continue

            img_hash = hashlib.md5(raw_bytes).hexdigest()
            if img_hash in seen_hashes:
                continue

            with Image.open(io.BytesIO(raw_bytes)) as im:
                w, h = im.size
                ratio = w / max(h, 1)
                # Filter out small icons, square avatars, and skinny promo banners
                if w < 450 or h < 200 or ratio < 0.45 or ratio > 3.6:
                    continue

                im = im.convert("RGB")
                if w > 1200:
                    new_h = int(h * (1200 / w))
                    im = im.resize((1200, new_h), Image.Resampling.LANCZOS)

                out_path = os.path.join(TMP_IMG_DIR, f"topic{topic_idx}_img{len(saved)+1}.png")
                im.save(out_path, format="PNG", optimize=True)
                with open(out_path, "rb") as f:
                    b64_data = base64.b64encode(f.read()).decode("ascii")

                saved.append({
                    "path": out_path,
                    "b64": b64_data,
                    "width": im.size[0],
                    "height": im.size[1],
                    "caption": cand["caption"],
                    "source": cand["source"],
                })
                seen_hashes.add(img_hash)
        except Exception:
            continue

    return saved


# ---------------- FEED INGESTION ----------------

def clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def fetch_recent_articles(history: dict) -> List[dict]:
    now_utc = datetime.now(timezone.utc)
    articles = []
    seen_urls_this_run = set()

    for source, (tier, url) in FEEDS.items():
        lookback_hours = 72 if tier == "tier1" else 36
        max_per_feed = 3 if tier == "tier1" else 4
        cutoff = now_utc - timedelta(hours=lookback_hours)

        try:
            feed = feedparser.parse(url, agent=HTTP_HEADERS["User-Agent"])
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
                if datetime.fromtimestamp(mktime(published), tz=timezone.utc) < cutoff:
                    continue

            if is_already_covered({"title": title, "link": link}, history):
                continue

            rss_summary = clean_html(entry.get("summary", ""))
            raw_html = None
            full_text = None
            try:
                raw_html = trafilatura.fetch_url(link)
                if raw_html:
                    full_text = trafilatura.extract(raw_html, include_tables=True, favor_recall=True)
            except Exception:
                pass

            body_full = full_text or rss_summary
            raw_iocs = extract_raw_iocs(body_full)
            img_candidates, code_snippets = extract_article_media(link, raw_html or "")

            if len(body_full) > 13000:
                excerpt = body_full[:9000] + "\n\n[...MIDDLE TRUNCATED...]\n\n" + body_full[-4000:]
            else:
                excerpt = body_full

            articles.append({
                "source": source,
                "tier": tier,
                "title": title,
                "link": link,
                "rss_summary": rss_summary[:500],
                "content": excerpt,
                "raw_iocs": raw_iocs,
                "image_candidates": img_candidates,
                "code_snippets": code_snippets,
            })
            seen_urls_this_run.add(link)
            count += 1

    return articles


# ---------------- GEMINI CALLS ----------------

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


def triage_and_cluster(client: genai.Client, articles: List[dict], history: dict) -> TriageResult:
    recent_titles = [e.get("canonical_title", "") for e in history.get("entries", [])[-30:]]
    recent_cves = sorted({c for e in history.get("entries", [])[-30:] for c in e.get("cves", [])})

    catalog = []
    for idx, a in enumerate(articles):
        ioc_counts = {k: len(v) for k, v in a["raw_iocs"].items() if v}
        catalog.append(
            f"[{idx}] ({a['tier'].upper()} | {a['source']}) {a['title']}\n"
            f"URL: {a['link']} | IOCs: {ioc_counts} | Images: {len(a['image_candidates'])}\n"
            f"Snippet: {a['rss_summary'][:300]}"
        )

    prompt = f"""
You are a Lead CTI Analyst preparing a concise, high-signal technical briefing for a SOC / EDR team.

Review the {len(articles)} collected articles:
1. MERGE DUPLICATES: Group articles covering the same malware campaign, CVE, or threat actor into ONE ClusteredTopic. Never repeat the same story or CVE.
2. SKIP PREVIOUSLY COVERED: Ignore titles/CVEs already covered recently:
   - Recent titles: {recent_titles}
   - Recent CVEs: {recent_cves}
3. DROP NON-ACTIONABLE NEWS: Exclude court sentencings, PR announcements, awards, podcasts, and legacy breaches with no active TTPs/IOCs.
4. SELECT TOP {MAX_STORIES_PER_BRIEF} UNIQUE HIGH-IMPACT THREATS: Prioritize active exploitation (KEV/zero-days), malware campaigns, cloud/identity attacks, and Tier-1 technical teardowns.
5. Write a tight 2-sentence `executive_overview`.

ARTICLES:
{chr(10).join(catalog)}
"""
    return call_gemini_json(client, prompt, TriageResult)


KQL_SCHEMA_REFERENCE = """
STRICT MICROSOFT DEFENDER XDR (MDE) & SENTINEL KQL SCHEMA RULES (NEVER INVENT TABLES OR COLUMNS):
- MDE tables ALWAYS use `Timestamp` (NOT `TimeGenerated`):
  * `DeviceProcessEvents`: Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, MD5, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ActionType
  * `DeviceNetworkEvents`: Timestamp, DeviceName, ActionType (valid: ConnectionSuccess, ListeningConnectionCreated, InboundConnectionAccepted), RemoteIP, RemotePort, RemoteUrl, LocalIP, LocalPort, InitiatingProcessFileName, InitiatingProcessCommandLine
  * `DeviceFileEvents`: Timestamp, DeviceName, ActionType (FileCreated, FileModified, FileRenamed), FileName, FolderPath, SHA256, MD5, SHA1, InitiatingProcessFileName, InitiatingProcessAccountName
  * `DeviceRegistryEvents`: Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName
  * `DeviceTvmSoftwareVulnerabilities`: DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel
  * `EmailEvents`: Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction
- Microsoft Sentinel tables ALWAYS use `TimeGenerated` (NOT `Timestamp`):
  * `SigninLogs`: TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, UserAgent, MfaDetail
  * `AuditLogs`: TimeGenerated, OperationName, Category, Result, InitiatedBy, TargetResources
  * `OfficeActivity`: TimeGenerated, UserId, Operation, OfficeWorkload, ClientIP, Parameters
  * `Syslog`: TimeGenerated, Computer, Facility, SeverityLevel, ProcessName, SyslogMessage
  * `DnsEvents`: TimeGenerated, Computer, Name, IPAddresses, QueryType
- NEVER use non-existent tables/columns like `DeviceLogFiles`, `LogContent`, `ActorFileName`, `Actor`, or `CommandLine`.
- Always parenthesize combined `or` + `and` conditions properly.
"""


def analyze_single_topic(
    client: genai.Client, topic: ClusteredTopic, cluster_articles: List[dict]
) -> DetailedThreatAdvisory:
    merged_raw_iocs = {
        k: sorted({x for a in cluster_articles for x in a["raw_iocs"][k]})
        for k in ("cves", "sha256", "sha1", "md5", "ips", "defanged_domains_urls")
    }
    raw_snippets = [s for a in cluster_articles for s in a.get("code_snippets", [])][:3]
    combined_sources = "\n\n====================\n\n".join(
        f"SOURCE: {a['source']}\nTITLE: {a['title']}\nURL: {a['link']}\nCONTENT:\n{a['content']}"
        for a in cluster_articles
    )

    prompt = f"""
You are a Senior Threat Intelligence & Detection Engineer preparing a CONCISE, technical team-session briefing for an MDE / Microsoft Sentinel SOC team.

Analyze the source report(s) about "{topic.canonical_title}". Be crisp, specific, and cut all filler:

1. ACTION PRIORITY: Pick exactly one: `EMERGENCY PATCH`, `BLOCK IOCs & HUNT`, `PROACTIVE HUNT`, or `MONITOR`.
2. EXECUTIVE SUMMARY: 2-3 sharp sentences covering who is targeted, how the attack works, and business impact.
3. ATTACK CHAIN (ALL OBSERVED STAGES): Chronological stages supported by the source (1-2 concise sentences per stage + exact commands, LOLBins, or file/network artifacts).
4. MAIN PAYLOAD ANALYSIS: 3-4 concise technical sentences detailing payload mechanics, delivery/decoding, persistence, and evasion.
5. KEY CODE / COMMAND SNIPPET: If the source contains an actual malicious command, PowerShell one-liner, YARA snippet, exploit payload, or config snippet, extract the single clearest snippet (max 12 lines). Otherwise return "". Never invent code.
6. MITRE ATT&CK MAPPING: Only verified official Enterprise ATT&CK IDs (e.g., T1059.001, T1562.001 for Disable/Modify Tools). Keep `observed_procedure` to 1 crisp sentence.
7. IOCs (STRICT ACCURACY):
   - Extract ALL genuine malicious IOCs from the article and verified against the regex candidates below.
   - Split SHA-256, SHA-1, and MD5 into their separate fields.
   - ALWAYS defang IPs/domains/URLs completely (e.g., `185[.]220[.]101[.]4`, `hxxps://evil[.]example`).
   - NEVER include benign news domains or generic OS filenames alone (`powershell.exe`, `cmd.exe`). Never invent IOCs.
8. KQL HUNTING QUERIES (2 to 3 HIGH-SIGNAL HUNTS):
   - Write 2-3 accurate, distinct hunts matching the actual threat telemetry (process/payload, network/IOC, file/registry/identity/TVM).
   - For each hunt include a 1-sentence `triage_note` explaining likely False Positives / Benign Positives and how to confirm True Positives.
   {KQL_SCHEMA_REFERENCE}
9. DETECTION & MITIGATION: 3-4 sharp, specific action bullets (exact patch versions, concrete hardening controls—no generic filler).

REGEX-EXTRACTED CANDIDATE IOCs:
{json.dumps(merged_raw_iocs, indent=2)}

EXTRACTED CODE BLOCKS FROM SOURCE HTML:
{json.dumps(raw_snippets, indent=2)}

SOURCE ARTICLES:
{combined_sources}
"""
    advisory = call_gemini_json(client, prompt, DetailedThreatAdvisory)
    advisory.sources = [f"{a['source']} — {a['link']}" for a in cluster_articles]
    return sanitize_advisory(advisory)


# ---------------- MASTER IOC SWEEP & CSV ----------------

def build_master_ioc_bundle(advisories: List[DetailedThreatAdvisory]) -> Tuple[dict, str]:
    sha256 = sorted({h for adv in advisories for h in adv.iocs.sha256_hashes})
    sha1 = sorted({h for adv in advisories for h in adv.iocs.sha1_hashes})
    md5 = sorted({h for adv in advisories for h in adv.iocs.md5_hashes})
    ips = sorted({refang(ip) for adv in advisories for ip in adv.iocs.ip_addresses})
    domains = sorted({
        refang(d).replace("https://", "").replace("http://", "").split("/")[0]
        for adv in advisories
        for d in adv.iocs.domains_and_urls
        if refang(d)
    })
    cves = sorted({c for adv in advisories for c in adv.iocs.cves})

    counts = {
        "sha256": len(sha256), "sha1": len(sha1), "md5": len(md5),
        "ips": len(ips), "domains": len(domains), "cves": len(cves),
    }

    blocks = ["// Master Daily IOC & CVE Exposure Sweep (Microsoft Defender XDR)"]
    if sha256 or sha1 or md5:
        conds = []
        if sha256:
            blocks.append(f'let MaliciousSHA256 = dynamic([{", ".join(f"{json.dumps(x)}" for x in sha256[:50])}]);')
            conds.append("SHA256 in~ (MaliciousSHA256)")
        if sha1:
            blocks.append(f'let MaliciousSHA1 = dynamic([{", ".join(f"{json.dumps(x)}" for x in sha1[:50])}]);')
            conds.append("SHA1 in~ (MaliciousSHA1)")
        if md5:
            blocks.append(f'let MaliciousMD5 = dynamic([{", ".join(f"{json.dumps(x)}" for x in md5[:50])}]);')
            conds.append("MD5 in~ (MaliciousMD5)")
        blocks.extend([
            "union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents",
            "| where Timestamp > ago(30d)",
            f"| where {' or '.join(conds)}",
            "| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5, InitiatingProcessCommandLine;",
            "",
        ])

    if ips or domains:
        conds = []
        if ips:
            blocks.append(f'let MaliciousIPs = dynamic([{", ".join(json.dumps(x) for x in ips[:50])}]);')
            conds.append("RemoteIP in (MaliciousIPs)")
        if domains:
            blocks.append(f'let MaliciousDomains = dynamic([{", ".join(json.dumps(x) for x in domains[:50])}]);')
            conds.append("RemoteUrl has_any (MaliciousDomains)")
        blocks.extend([
            "DeviceNetworkEvents",
            "| where Timestamp > ago(30d)",
            f"| where {' or '.join(conds)}",
            "| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort;",
            "",
        ])

    if cves:
        blocks.extend([
            f'let TrackedCVEs = dynamic([{", ".join(json.dumps(x) for x in cves[:50])}]);',
            "DeviceTvmSoftwareVulnerabilities",
            "| where CveId in~ (TrackedCVEs)",
            "| summarize AffectedDevices = dcount(DeviceName), SampleDevices = make_set(DeviceName, 10) by CveId, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel;",
        ])

    if len(blocks) == 1:
        blocks.append("// No raw file hashes, network IOCs, or CVEs disclosed today — run behavioral KQL hunts above.")

    return counts, "\n".join(blocks)


def save_ioc_csv(advisories: List[DetailedThreatAdvisory], today: str) -> str:
    csv_path = f"reports/iocs_{today}.csv"
    rows = []
    for adv in advisories:
        for h in adv.iocs.sha256_hashes:
            rows.append(["Sha256", h, adv.headline, adv.severity.upper(), today])
        for h in adv.iocs.sha1_hashes:
            rows.append(["Sha1", h, adv.headline, adv.severity.upper(), today])
        for h in adv.iocs.md5_hashes:
            rows.append(["Md5", h, adv.headline, adv.severity.upper(), today])
        for ip in adv.iocs.ip_addresses:
            rows.append(["IpAddress", refang(ip), adv.headline, adv.severity.upper(), today])
        for d in adv.iocs.domains_and_urls:
            rows.append(["DomainOrUrl", refang(d), adv.headline, adv.severity.upper(), today])
        for c in adv.iocs.cves:
            rows.append(["CVE", c, adv.headline, adv.severity.upper(), today])

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["IndicatorType", "IndicatorValue", "ThreatAdvisory", "Severity", "Date"])
        writer.writerows(rows)
    return csv_path


# ---------------- PUBLICATION-GRADE PDF (HTML + WEASYPRINT) ----------------

SEV_STYLES = {
    "CRITICAL": ("#FEE2E2", "#991B1B"),
    "HIGH": ("#FFEDD5", "#9A3412"),
    "MEDIUM": ("#FEF3C7", "#92400E"),
    "LOW": ("#DCFCE7", "#166534"),
}


def build_pdf_html(
    today: str,
    overview: str,
    advisories: List[DetailedThreatAdvisory],
    media_map: Dict[int, List[dict]],
    kev_map: Dict[str, dict],
    epss_map: Dict[str, dict],
    ioc_counts: dict,
    master_kql: str,
) -> str:
    esc = html.escape
    crit_count = sum(1 for a in advisories if a.severity.upper() == "CRITICAL")
    kev_hits = sum(1 for a in advisories for c in a.iocs.cves if c in kev_map)
    total_iocs = ioc_counts["sha256"] + ioc_counts["sha1"] + ioc_counts["md5"] + ioc_counts["ips"] + ioc_counts["domains"]

    summary_rows_html = []
    for i, adv in enumerate(advisories, start=1):
        sev = adv.severity.upper()
        bg, fg = SEV_STYLES.get(sev, ("#E2E8F0", "#1E293B"))
        cve_text = ", ".join(adv.iocs.cves[:4]) + ("..." if len(adv.iocs.cves) > 4 else "") if adv.iocs.cves else "—"
        summary_rows_html.append(f"""
        <tr>
          <td style="text-align:center;font-weight:700;">{i}</td>
          <td><span class="pill" style="background:{bg};color:{fg};">{esc(sev)}</span></td>
          <td><span class="action-tag">{esc(adv.action_priority)}</span></td>
          <td><strong>{esc(adv.headline)}</strong><br><span class="muted">{esc(adv.threat_actor_or_family)}</span></td>
          <td class="mono-sm">{esc(cve_text)}</td>
        </tr>""")

    advisory_sections = []
    for idx, adv in enumerate(advisories, start=1):
        sev = adv.severity.upper()
        bg, fg = SEV_STYLES.get(sev, ("#E2E8F0", "#1E293B"))

        # Visual horizontal attack chain chevron strip
        flow_cards = []
        for s in adv.attack_chain:
            flow_cards.append(f"""
            <div class="flow-step">
              <div class="flow-stage">{esc(s.stage)}</div>
              <div class="flow-tactic">{esc(s.tactic)}</div>
            </div>""")
        flow_html = '<div class="flow-arrow">&#8594;</div>'.join(flow_cards)

        # Attack chain table
        chain_rows = "".join(
            f"<tr><td><strong>{esc(s.stage)}</strong><br><span class='muted'>{esc(s.tactic)}</span></td>"
            f"<td>{esc(s.technical_details)}</td>"
            f"<td class='mono-sm'>{esc(s.commands_or_artifacts)}</td></tr>"
            for s in adv.attack_chain
        )

        # Key code snippet card (if extracted from article)
        code_snippet_html = ""
        if adv.key_code_snippet.strip():
            code_snippet_html = f"""
            <h3>Observed Payload / Command Snippet</h3>
            <pre class="code-box">{esc(adv.key_code_snippet.strip())}</pre>"""

        # Embedded source screenshots / diagrams
        imgs = media_map.get(idx, [])
        images_html = ""
        if imgs:
            img_cards = []
            for im in imgs:
                img_cards.append(f"""
                <figure class="img-card">
                  <img src="data:image/png;base64,{im['b64']}" alt="{esc(im['caption'])}" />
                  <figcaption>{esc(im['caption'])} <span class="muted">({esc(im['source'])})</span></figcaption>
                </figure>""")
            images_html = f"<h3>Technical Visuals &amp; Screenshots from Source</h3><div class='img-grid'>{''.join(img_cards)}</div>"

        # MITRE ATT&CK table
        mitre_rows = "".join(
            f"<tr><td>{esc(m.tactic)}</td><td class='mono-sm'><strong>{esc(m.technique_id)}</strong></td>"
            f"<td>{esc(m.technique_name)}</td><td>{esc(m.observed_procedure)}</td></tr>"
            for m in adv.mitre_attack_mapping
        )

        # Non-empty IOCs only (with CISA KEV + EPSS enrichment on CVEs)
        ioc_rows = []
        if adv.iocs.cves:
            enriched = "<br>".join(esc(format_cve_badge_text(c, kev_map, epss_map)) for c in adv.iocs.cves)
            ioc_rows.append(f"<tr><td><strong>CVEs (KEV &amp; EPSS)</strong></td><td class='mono-sm'>{enriched}</td></tr>")
        for label, vals in [
            ("SHA-256", adv.iocs.sha256_hashes),
            ("SHA-1", adv.iocs.sha1_hashes),
            ("MD5", adv.iocs.md5_hashes),
            ("IPs (Defanged)", adv.iocs.ip_addresses),
            ("Domains / URLs", adv.iocs.domains_and_urls),
            ("Paths / Registry", adv.iocs.file_paths_and_registry),
        ]:
            if vals:
                items_html = "<br>".join(esc(v) for v in vals)
                ioc_rows.append(f"<tr><td><strong>{label}</strong></td><td class='mono-sm'>{items_html}</td></tr>")

        if ioc_rows:
            ioc_block = f"<table><thead><tr><th style='width:24%;'>Category</th><th>Verified Indicators</th></tr></thead><tbody>{''.join(ioc_rows)}</tbody></table>"
        else:
            ioc_block = "<div class='note-box'>No public file hashes or network IOCs disclosed in source advisories yet — prioritize the behavioral KQL hunts below.</div>"

        # Hunting queries + TP/FP triage notes
        hunts_html = []
        for q_i, q in enumerate(adv.hunting_queries, start=1):
            hunts_html.append(f"""
            <div class="hunt-block">
              <div class="hunt-title">Hunt {q_i}: {esc(q.title)} <span class="table-pill">{esc(q.platform)} · {esc(q.target_table)}</span></div>
              <div class="hunt-purpose">{esc(q.purpose)}</div>
              <pre class="code-box">{esc(q.kql)}</pre>
              <div class="triage-note"><strong>TP/FP Triage Note:</strong> {esc(q.triage_note)}</div>
            </div>""")

        mitigations_html = "".join(f"<li>{esc(tip)}</li>" for tip in adv.detection_and_mitigation)
        refs_html = "".join(f"<li>{esc(src)}</li>" for src in adv.sources)

        advisory_sections.append(f"""
        <section class="advisory">
          <div class="adv-header">
            <div class="adv-badges">
              <span class="pill" style="background:{bg};color:{fg};">{esc(sev)}</span>
              <span class="action-tag">{esc(adv.action_priority)}</span>
            </div>
            <h2>{idx}. {esc(adv.headline)}</h2>
            <div class="adv-meta">
              <strong>Actor / Family:</strong> {esc(adv.threat_actor_or_family)} &nbsp;|&nbsp;
              <strong>Platforms:</strong> {esc(', '.join(adv.affected_platforms) or 'Various')}
            </div>
          </div>

          <p class="summary-text">{esc(adv.executive_summary)}</p>

          <h3>Attack Chain Overview</h3>
          <div class="flow-bar">{flow_html}</div>
          <table>
            <thead><tr><th style="width:20%;">Stage &amp; Tactic</th><th style="width:46%;">Technical Behavior</th><th style="width:34%;">Commands / Artifacts</th></tr></thead>
            <tbody>{chain_rows}</tbody>
          </table>

          <h3>Main Payload &amp; Technical Breakdown</h3>
          <p>{esc(adv.main_payload_analysis)}</p>
          {code_snippet_html}
          {images_html}

          <h3>MITRE ATT&amp;CK Mapping</h3>
          <table>
            <thead><tr><th style="width:18%;">Tactic</th><th style="width:14%;">ID</th><th style="width:24%;">Technique</th><th style="width:44%;">Observed Procedure</th></tr></thead>
            <tbody>{mitre_rows}</tbody>
          </table>

          <h3>Indicators of Compromise (IOCs)</h3>
          {ioc_block}

          <h3>KQL Hunting Queries (MDE &amp; Sentinel)</h3>
          {''.join(hunts_html)}

          <h3>Actionable Mitigations</h3>
          <ul class="tight-list">{mitigations_html}</ul>

          <div class="refs"><strong>Sources:</strong><ul class="tight-list">{refs_html}</ul></div>
        </section>""")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  @page {{
    size: A4;
    margin: 14mm 13mm 16mm 13mm;
    @bottom-left {{ content: "TLP:CLEAR  |  Daily Cyber Threat Intelligence & Hunting Briefing ({today})"; font-size: 7.5pt; color: #64748B; font-family: "Liberation Sans", "DejaVu Sans", sans-serif; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7.5pt; color: #64748B; font-family: "Liberation Sans", "DejaVu Sans", sans-serif; }}
  }}
  body {{ font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 9pt; line-height: 1.42; color: #0F172A; margin: 0; }}
  .cover-banner {{ background: linear-gradient(135deg, #0F172A 0%, #1E3A5F 100%); color: #FFFFFF; padding: 18px 20px; border-radius: 8px; margin-bottom: 14px; }}
  .tlp-tag {{ display: inline-block; background: #0EA5E9; color: #0F172A; font-weight: 700; font-size: 7.5pt; padding: 2px 8px; border-radius: 99px; letter-spacing: 0.6px; margin-bottom: 6px; }}
  .cover-banner h1 {{ margin: 2px 0 4px 0; font-size: 17pt; letter-spacing: -0.2px; }}
  .cover-sub {{ font-size: 9pt; color: #CBD5E1; }}
  .kpi-grid {{ display: flex; gap: 10px; margin-bottom: 14px; }}
  .kpi-card {{ flex: 1; background: #F8FAFC; border: 1px solid #CBD5E1; border-top: 3px solid #1E3A5F; border-radius: 6px; padding: 8px 10px; text-align: center; }}
  .kpi-num {{ font-size: 15pt; font-weight: 700; color: #0F172A; }}
  .kpi-label {{ font-size: 7.5pt; color: #475569; text-transform: uppercase; letter-spacing: 0.4px; }}
  h2 {{ font-size: 12.5pt; color: #0F172A; margin: 4px 0 6px 0; }}
  h3 {{ font-size: 9.8pt; color: #1E3A5F; margin: 11px 0 5px 0; border-bottom: 1px solid #E2E8F0; padding-bottom: 2px; text-transform: uppercase; letter-spacing: 0.3px; }}
  .advisory {{ page-break-before: always; }}
  .adv-header {{ background: #F8FAFC; border-left: 4px solid #1E3A5F; padding: 9px 12px; border-radius: 4px; margin-bottom: 8px; }}
  .adv-badges {{ margin-bottom: 4px; }}
  .adv-meta {{ font-size: 8.2pt; color: #334155; }}
  .pill {{ display: inline-block; font-size: 7.2pt; font-weight: 700; padding: 2px 7px; border-radius: 99px; letter-spacing: 0.4px; }}
  .action-tag {{ display: inline-block; background: #E0E7FF; color: #1E3A8A; font-size: 7.2pt; font-weight: 700; padding: 2px 7px; border-radius: 4px; margin-left: 4px; }}
  .table-pill {{ display: inline-block; background: #E2E8F0; color: #1E293B; font-size: 7.2pt; font-weight: 600; padding: 1px 6px; border-radius: 4px; margin-left: 6px; font-family: "DejaVu Sans Mono", monospace; }}
  .summary-text {{ margin: 6px 0 8px 0; }}
  .muted {{ color: #64748B; font-size: 8pt; }}
  .mono-sm {{ font-family: "DejaVu Sans Mono", monospace; font-size: 7.6pt; word-break: break-all; }}
  table {{ width: 100%; border-collapse: collapse; margin: 6px 0 10px 0; font-size: 8.2pt; }}
  th {{ background: #1E3A5F; color: #FFFFFF; text-align: left; padding: 5px 7px; font-weight: 700; font-size: 8pt; }}
  td {{ border: 1px solid #CBD5E1; padding: 5px 7px; vertical-align: top; }}
  tr {{ break-inside: avoid; }}
  tbody tr:nth-child(even) {{ background: #F8FAFC; }}
  .flow-bar {{ display: flex; align-items: center; flex-wrap: wrap; gap: 4px; margin: 6px 0 8px 0; }}
  .flow-step {{ background: #EFF6FF; border: 1px solid #93C5FD; border-radius: 5px; padding: 4px 8px; text-align: center; flex: 1; min-width: 85px; }}
  .flow-stage {{ font-size: 7pt; font-weight: 700; color: #1E3A8A; text-transform: uppercase; }}
  .flow-tactic {{ font-size: 7.8pt; color: #0F172A; font-weight: 600; }}
  .flow-arrow {{ font-weight: 700; color: #64748B; font-size: 10pt; }}
  .code-box {{ background: #0F172A; color: #E2E8F0; border-left: 3px solid #38BDF8; padding: 8px 10px; border-radius: 5px; font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; line-height: 1.38; white-space: pre-wrap; word-break: break-word; margin: 4px 0 6px 0; break-inside: avoid; }}
  .hunt-block {{ margin-bottom: 9px; break-inside: avoid; }}
  .hunt-title {{ font-weight: 700; font-size: 8.6pt; color: #0F172A; }}
  .hunt-purpose {{ font-size: 8.1pt; color: #475569; margin: 2px 0 3px 0; }}
  .triage-note {{ background: #FEFCE8; border-left: 3px solid #CA8A04; padding: 4px 8px; font-size: 7.9pt; color: #713F12; border-radius: 3px; }}
  .note-box {{ background: #F1F5F9; border-left: 3px solid #64748B; padding: 6px 10px; font-size: 8.2pt; color: #334155; border-radius: 4px; }}
  .img-grid {{ display: flex; flex-direction: column; gap: 8px; margin: 6px 0; }}
  .img-card {{ margin: 0; border: 1px solid #CBD5E1; border-radius: 6px; padding: 6px; background: #FFFFFF; text-align: center; break-inside: avoid; }}
  .img-card img {{ max-width: 100%; max-height: 290px; object-fit: contain; border-radius: 3px; }}
  .img-card figcaption {{ font-size: 7.6pt; color: #475569; margin-top: 4px; }}
  .tight-list {{ margin: 4px 0 8px 0; padding-left: 16px; }}
  .tight-list li {{ margin-bottom: 3px; }}
  .refs {{ font-size: 7.8pt; color: #475569; margin-top: 8px; }}
  .appendix {{ page-break-before: always; }}
</style>
</head>
<body>
  <div class="cover-banner">
    <span class="tlp-tag">TLP:CLEAR &nbsp;|&nbsp; MDE &amp; SENTINEL SOC BRIEFING</span>
    <h1>Cyber Threat Intelligence &amp; Hunting Briefing</h1>
    <div class="cover-sub">Date: {today} (IST) &nbsp;|&nbsp; Deduplicated Multi-Source CTI + Live CISA KEV &amp; FIRST EPSS Enrichment</div>
  </div>

  <div class="kpi-grid">
    <div class="kpi-card"><div class="kpi-num">{len(advisories)}</div><div class="kpi-label">Threats Analyzed</div></div>
    <div class="kpi-card"><div class="kpi-num" style="color:#991B1B;">{crit_count}</div><div class="kpi-label">Critical Severity</div></div>
    <div class="kpi-card"><div class="kpi-num" style="color:#9A3412;">{kev_hits}</div><div class="kpi-label">CISA KEV Matches</div></div>
    <div class="kpi-card"><div class="kpi-num">{ioc_counts['cves']}</div><div class="kpi-label">Tracked CVEs</div></div>
    <div class="kpi-card"><div class="kpi-num">{total_iocs}</div><div class="kpi-label">Verified IOCs</div></div>
  </div>

  <h3>Executive Overview</h3>
  <p>{esc(overview)}</p>

  <h3>Threat Matrix at a Glance</h3>
  <table>
    <thead><tr><th style="width:5%;">#</th><th style="width:12%;">Severity</th><th style="width:18%;">Action</th><th style="width:45%;">Threat Advisory &amp; Actor</th><th style="width:20%;">CVEs</th></tr></thead>
    <tbody>{''.join(summary_rows_html)}</tbody>
  </table>

  {''.join(advisory_sections)}

  <section class="appendix">
    <h2>Appendix: Consolidated Master IOC &amp; CVE Sweep</h2>
    <p>Copy-paste into Microsoft Defender XDR Advanced Hunting to sweep across all public SHA-256 ({ioc_counts['sha256']}), SHA-1 ({ioc_counts['sha1']}), MD5 ({ioc_counts['md5']}), IPs ({ioc_counts['ips']}), Domains ({ioc_counts['domains']}), and CVEs ({ioc_counts['cves']}) from today's briefing. Also exported as <code>iocs_{today}.csv</code>.</p>
    <pre class="code-box">{esc(master_kql)}</pre>
  </section>
</body>
</html>"""


# ---------------- POLISHED WORD (.docx) BUILDER ----------------

def shade_cell(cell, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill_hex)
    tc_pr.append(shd)


def set_cell_margins(cell, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def configure_row_props(row, is_header: bool = False) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tr_pr.append(OxmlElement("w:cantSplit"))
    if is_header:
        tr_pr.append(OxmlElement("w:tblHeader"))


def add_code_box_docx(doc: Document, code_text: str) -> None:
    table = doc.add_table(rows=1, cols=1)
    table.style = "Table Grid"
    cell = table.cell(0, 0)
    shade_cell(cell, "0F172A")
    set_cell_margins(cell, top=100, bottom=100, left=140, right=140)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(2)
    run = p.add_run(code_text.strip())
    run.font.name = "Consolas"
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor(0xE2, 0xE8, 0xF0)


def add_styled_table_docx(
    doc: Document,
    headers: List[str],
    rows: List[List[object]],
    col_widths: Optional[List[float]] = None,
    sev_col_idx: Optional[int] = None,
) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    configure_row_props(table.rows[0], is_header=True)

    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        shade_cell(cell, "1E3A5F")
        set_cell_margins(cell)
        if col_widths:
            cell.width = Inches(col_widths[i])
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(header)
        run.bold = True
        run.font.name = "Calibri"
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    for r_idx, row_vals in enumerate(rows, start=1):
        row = table.rows[r_idx]
        configure_row_props(row)
        default_bg = "FFFFFF" if r_idx % 2 == 1 else "F8FAFC"
        for c_idx, val in enumerate(row_vals):
            cell = row.cells[c_idx]
            set_cell_margins(cell)
            if col_widths:
                cell.width = Inches(col_widths[c_idx])

            bg = default_bg
            fg_rgb = RGBColor(0x0F, 0x17, 0x2A)
            is_bold = False
            if sev_col_idx is not None and c_idx == sev_col_idx and isinstance(val, str):
                sev_bg, sev_fg = SEV_STYLES.get(val.upper(), ("#E2E8F0", "#1E293B"))
                bg = sev_bg.lstrip("#")
                fg_rgb = RGBColor.from_string(sev_fg.lstrip("#"))
                is_bold = True
            shade_cell(cell, bg)

            # Render list items as separate paragraphs so IOCs never concatenate!
            lines = val if isinstance(val, list) else [str(val or "—")]
            for l_i, line_txt in enumerate(lines):
                p = cell.paragraphs[0] if l_i == 0 else cell.add_paragraph()
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(2 if l_i < len(lines) - 1 else 0)
                run = p.add_run(line_txt)
                run.font.name = "Calibri"
                run.font.size = Pt(8.5)
                run.bold = is_bold
                run.font.color.rgb = fg_rgb


def save_all_outputs(
    overview: str,
    advisories: List[DetailedThreatAdvisory],
    media_map: Dict[int, List[dict]],
    kev_map: Dict[str, dict],
    epss_map: Dict[str, dict],
) -> Dict[str, str]:
    os.makedirs("reports", exist_ok=True)
    today = datetime.now(IST).strftime("%Y-%m-%d")
    pdf_path = f"reports/Threat_Brief_{today}.pdf"
    docx_path = f"reports/Threat_Brief_{today}.docx"
    md_path = f"reports/Threat_Brief_{today}.md"

    ioc_counts, master_kql = build_master_ioc_bundle(advisories)
    csv_path = save_ioc_csv(advisories, today)

    # 1. PDF via WeasyPrint
    html_content = build_pdf_html(today, overview, advisories, media_map, kev_map, epss_map, ioc_counts, master_kql)
    try:
        from weasyprint import HTML
        HTML(string=html_content).write_pdf(pdf_path)
    except Exception as e:
        print(f"[WARN] PDF generation failed ({e}); continuing with DOCX/MD/CSV.")
        pdf_path = ""

    # 2. Polished Word Document (.docx)
    doc = Document()
    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(9.5)
    for section in doc.sections:
        section.top_margin = Inches(0.55)
        section.bottom_margin = Inches(0.55)
        section.left_margin = Inches(0.6)
        section.right_margin = Inches(0.6)

    # Dark banner header on Page 1
    banner = doc.add_table(rows=1, cols=1)
    bcell = banner.cell(0, 0)
    shade_cell(bcell, "0F172A")
    set_cell_margins(bcell, top=160, bottom=160, left=180, right=180)
    bp = bcell.paragraphs[0]
    r1 = bp.add_run(f"TLP:CLEAR  |  MDE & SENTINEL SOC BRIEFING  |  {today}\n")
    r1.font.size = Pt(8)
    r1.bold = True
    r1.font.color.rgb = RGBColor(0x38, 0xBD, 0xF8)
    r2 = bp.add_run("Cyber Threat Intelligence & Hunting Briefing")
    r2.font.size = Pt(16)
    r2.bold = True
    r2.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    doc.add_heading("Executive Overview", level=1)
    doc.add_paragraph(overview)

    summary_rows = [
        [
            str(i),
            adv.severity.upper(),
            adv.action_priority,
            f"{adv.headline}\n({adv.threat_actor_or_family})",
            ", ".join(adv.iocs.cves[:4]) + ("..." if len(adv.iocs.cves) > 4 else "") if adv.iocs.cves else "—",
        ]
        for i, adv in enumerate(advisories, start=1)
    ]
    add_styled_table_docx(
        doc,
        ["#", "Severity", "Action", "Threat Advisory & Actor", "CVEs"],
        summary_rows,
        col_widths=[0.35, 0.85, 1.35, 3.35, 1.4],
        sev_col_idx=1,
    )

    for idx, adv in enumerate(advisories, start=1):
        doc.add_page_break()
        doc.add_heading(f"{idx}. [{adv.severity.upper()}] {adv.headline}", level=1)
        meta = doc.add_paragraph()
        meta.add_run("Action Priority: ").bold = True
        meta.add_run(f"{adv.action_priority}   |   ")
        meta.add_run("Actor / Family: ").bold = True
        meta.add_run(f"{adv.threat_actor_or_family}\n")
        meta.add_run("Platforms: ").bold = True
        meta.add_run(", ".join(adv.affected_platforms) or "Various")

        doc.add_paragraph(adv.executive_summary)

        doc.add_heading("Attack Chain Breakdown", level=2)
        if adv.attack_chain:
            add_styled_table_docx(
                doc,
                ["Stage & Tactic", "Technical Behavior", "Commands / Artifacts"],
                [[f"{s.stage}\n({s.tactic})", s.technical_details, s.commands_or_artifacts] for s in adv.attack_chain],
                col_widths=[1.4, 3.4, 2.5],
            )

        doc.add_heading("Main Payload & Technical Analysis", level=2)
        doc.add_paragraph(adv.main_payload_analysis)
        if adv.key_code_snippet.strip():
            add_code_box_docx(doc, adv.key_code_snippet)

        # Embed downloaded article screenshots/diagrams
        for im in media_map.get(idx, []):
            try:
                max_w = 6.2
                aspect = im["width"] / max(im["height"], 1)
                pic_w = min(max_w, 3.6 * aspect)
                doc.add_picture(im["path"], width=Inches(pic_w))
                cap = doc.add_paragraph(f"Figure: {im['caption']} ({im['source']})")
                cap.runs[0].italic = True
                cap.runs[0].font.size = Pt(8)
                cap.runs[0].font.color.rgb = RGBColor(0x47, 0x55, 0x69)
            except Exception:
                pass

        doc.add_heading("MITRE ATT&CK Mapping", level=2)
        if adv.mitre_attack_mapping:
            add_styled_table_docx(
                doc,
                ["Tactic", "ID", "Technique", "Observed Procedure"],
                [[m.tactic, m.technique_id, m.technique_name, m.observed_procedure] for m in adv.mitre_attack_mapping],
                col_widths=[1.3, 0.9, 1.8, 3.3],
            )

        doc.add_heading("Indicators of Compromise (IOCs)", level=2)
        ioc_table_rows = []
        if adv.iocs.cves:
            ioc_table_rows.append(["CVEs (KEV & EPSS)", [format_cve_badge_text(c, kev_map, epss_map) for c in adv.iocs.cves]])
        for lbl, vals in [
            ("SHA-256", adv.iocs.sha256_hashes),
            ("SHA-1", adv.iocs.sha1_hashes),
            ("MD5", adv.iocs.md5_hashes),
            ("IPs (Defanged)", adv.iocs.ip_addresses),
            ("Domains / URLs", adv.iocs.domains_and_urls),
            ("Paths / Registry", adv.iocs.file_paths_and_registry),
        ]:
            if vals:
                ioc_table_rows.append([lbl, vals])

        if ioc_table_rows:
            add_styled_table_docx(doc, ["Category", "Verified Indicators"], ioc_table_rows, col_widths=[1.6, 5.7])
        else:
            doc.add_paragraph("No public file hashes or network IOCs disclosed yet — use behavioral KQL hunts below.")

        doc.add_heading("KQL Hunting Queries (MDE & Sentinel)", level=2)
        for q_i, q in enumerate(adv.hunting_queries, start=1):
            qp = doc.add_paragraph()
            qp.add_run(f"Hunt {q_i}: {q.title} ").bold = True
            qp.add_run(f"[{q.platform} · {q.target_table}] — {q.purpose}")
            add_code_box_docx(doc, q.kql)
            tp = doc.add_paragraph()
            tp.add_run("TP/FP Triage Note: ").bold = True
            tp.add_run(q.triage_note)

        doc.add_heading("Actionable Mitigations", level=2)
        for tip in adv.detection_and_mitigation:
            doc.add_paragraph(tip, style="List Bullet")

        doc.add_heading("Sources", level=2)
        for src in adv.sources:
            doc.add_paragraph(src, style="List Bullet")

    doc.add_page_break()
    doc.add_heading("Appendix: Consolidated Master IOC & CVE Sweep", level=1)
    doc.add_paragraph(f"Also exported as reports/iocs_{today}.csv for Defender Custom Indicators / Sentinel Watchlist.")
    add_code_box_docx(doc, master_kql)
    doc.save(docx_path)

    # 3. Clean Markdown (.md)
    md = [
        f"# Cyber Threat Intelligence & Hunting Briefing — {today}",
        "",
        f"> **Executive Overview:** {overview}",
        "",
        "| # | Severity | Action | Threat Advisory | Actor / Family | CVEs |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for i, adv in enumerate(advisories, start=1):
        cves_s = ", ".join(adv.iocs.cves[:4]) + ("..." if len(adv.iocs.cves) > 4 else "") if adv.iocs.cves else "—"
        md.append(f"| {i} | **{adv.severity.upper()}** | `{adv.action_priority}` | {adv.headline} | {adv.threat_actor_or_family} | {cves_s} |")
    md.append("")

    for idx, adv in enumerate(advisories, start=1):
        md.extend([
            "---",
            f"## {idx}. [{adv.severity.upper()}] {adv.headline}",
            f"- **Action:** `{adv.action_priority}` | **Actor / Family:** {adv.threat_actor_or_family} | **Platforms:** {', '.join(adv.affected_platforms) or 'Various'}",
            "",
            adv.executive_summary,
            "",
            "### Attack Chain",
            "| Stage | Tactic | Technical Behavior | Commands / Artifacts |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in adv.attack_chain:
            md.append(f"| {s.stage} | {s.tactic} | {s.technical_details.replace('|', '/')} | {s.commands_or_artifacts.replace('|', '/')} |")
        md.extend(["", "### Main Payload Analysis", adv.main_payload_analysis, ""])
        if adv.key_code_snippet.strip():
            md.extend(["```text", adv.key_code_snippet.strip(), "```", ""])

        md.extend([
            "### MITRE ATT&CK Mapping",
            "| Tactic | ID | Technique | Observed Procedure |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for m in adv.mitre_attack_mapping:
            md.append(f"| {m.tactic} | `{m.technique_id}` | {m.technique_name} | {m.observed_procedure.replace('|', '/')} |")

        md.extend(["", "### Indicators of Compromise (IOCs)"])
        has_ioc = False
        if adv.iocs.cves:
            has_ioc = True
            md.append("- **CVEs (KEV & EPSS):** " + "; ".join(f"`{format_cve_badge_text(c, kev_map, epss_map)}`" for c in adv.iocs.cves))
        for lbl, vals in [
            ("SHA-256", adv.iocs.sha256_hashes),
            ("SHA-1", adv.iocs.sha1_hashes),
            ("MD5", adv.iocs.md5_hashes),
            ("IPs", adv.iocs.ip_addresses),
            ("Domains / URLs", adv.iocs.domains_and_urls),
            ("Paths / Registry", adv.iocs.file_paths_and_registry),
        ]:
            if vals:
                has_ioc = True
                md.append(f"- **{lbl}:** " + ", ".join(f"`{v}`" for v in vals))
        if not has_ioc:
            md.append("- *No public hashes or network IOCs disclosed yet — use behavioral KQL hunts below.*")

        md.extend(["", "### KQL Hunting Queries"])
        for q_i, q in enumerate(adv.hunting_queries, start=1):
            md.extend([
                f"**Hunt {q_i}: {q.title}** (`{q.platform} · {q.target_table}`) — {q.purpose}",
                "```kql",
                q.kql,
                "```",
                f"> **TP/FP Triage Note:** {q.triage_note}",
                "",
            ])

        md.append("### Actionable Mitigations")
        md.extend(f"- {tip}" for tip in adv.detection_and_mitigation)
        md.append("")
        md.append("**Sources:** " + " | ".join(adv.sources))
        md.append("")

    md.extend([
        "---",
        "## Appendix: Consolidated Master IOC & CVE Sweep",
        "```kql",
        master_kql,
        "```",
        "",
    ])
    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    return {"pdf": pdf_path, "docx": docx_path, "md": md_path, "csv": csv_path}


# ---------------- MAIN ----------------

if __name__ == "__main__":
    print("Loading 14-day deduplication history...")
    history = load_seen_history(retention_days=14)

    print(f"Fetching threat intel across {len(FEEDS)} sources...")
    articles = fetch_recent_articles(history)
    print(f"Collected {len(articles)} fresh articles.")

    if not articles:
        print("No new unseen articles found. Exiting cleanly.")
        raise SystemExit(0)

    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

    print("Pass 1: Deduplicating & ranking top threats...")
    triage = triage_and_cluster(client, articles, history)
    selected = triage.selected_topics[:MAX_STORIES_PER_BRIEF]
    print(f"Selected {len(selected)} unique high-impact topics.")

    advisories: List[DetailedThreatAdvisory] = []
    media_map: Dict[int, List[dict]] = {}
    now_iso = datetime.now(timezone.utc).isoformat()

    for idx, topic in enumerate(selected, start=1):
        valid_indices = [i for i in topic.article_indices if 0 <= i < len(articles)]
        if not valid_indices:
            continue
        cluster_arts = [articles[i] for i in valid_indices]
        print(f"Pass 2 ({idx}/{len(selected)}): Analyzing '{topic.canonical_title}'...")
        adv = analyze_single_topic(client, topic, cluster_arts)
        advisories.append(adv)

        imgs = download_verified_images(cluster_arts, idx, max_images=2)
        if imgs:
            media_map[len(advisories)] = imgs
            print(f"  -> Embedded {len(imgs)} technical image(s) from source article(s).")

        history["entries"].append({
            "seen_at": now_iso,
            "canonical_title": adv.headline,
            "normalized_title": normalize_title(adv.headline),
            "url_hashes": [url_hash(a["link"]) for a in cluster_arts],
            "cves": sorted(set(topic.primary_cves + adv.iocs.cves)),
        })
        if idx < len(selected):
            time.sleep(5)

    if not advisories:
        print("No actionable advisories produced. Exiting cleanly.")
        raise SystemExit(0)

    all_cves = [c for adv in advisories for c in adv.iocs.cves]
    print(f"Enriching {len(set(all_cves))} unique CVE(s) via CISA KEV & FIRST EPSS...")
    kev_map = fetch_cisa_kev()
    epss_map = fetch_epss_scores(all_cves)

    outputs = save_all_outputs(triage.executive_overview, advisories, media_map, kev_map, epss_map)
    save_seen_history(history)
    print(f"Done! Generated: {outputs}")

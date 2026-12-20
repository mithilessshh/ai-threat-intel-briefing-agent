import os
import re
from datetime import datetime, timedelta, timezone
from time import mktime
from typing import List

import feedparser
import trafilatura
from docx import Document
from google import genai
from pydantic import BaseModel

IST = timezone(timedelta(hours=5, minutes=30))

FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "Palo Alto Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "CISA Advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "Dark Reading": "https://www.darkreading.com/rss.xml",
}


class ThreatStory(BaseModel):
    headline: str
    severity: str  # Critical, High, Medium, Low
    summary: str
    cves: List[str]
    mitre_techniques: List[str]
    iocs: List[str]
    kql_hunting_idea: str
    sources: List[str]


class DailyBriefing(BaseModel):
    executive_overview: str
    stories: List[ThreatStory]


def clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def fetch_recent_articles(hours: int = 36, max_per_feed: int = 4) -> List[dict]:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    articles = []
    fallback_articles = []

    for source, url in FEEDS.items():
        try:
            feed = feedparser.parse(url, agent="Mozilla/5.0 (compatible; ThreatIntelBot/1.0)")
        except Exception as e:
            print(f"[WARN] Failed to fetch feed {source}: {e}")
            continue

        count = 0
        for idx, entry in enumerate(feed.entries):
            if count >= max_per_feed:
                break

            link = entry.get("link", "")
            title = entry.get("title", "Untitled")
            rss_summary = clean_html(entry.get("summary", ""))

            published = entry.get("published_parsed") or entry.get("updated_parsed")
            is_recent = True
            if published:
                pub_dt = datetime.fromtimestamp(mktime(published), tz=timezone.utc)
                if pub_dt < cutoff:
                    is_recent = False

            full_text = None
            if is_recent or idx < 2:
                try:
                    downloaded = trafilatura.fetch_url(link)
                    full_text = trafilatura.extract(downloaded) if downloaded else None
                except Exception:
                    full_text = None

            item = {
                "source": source,
                "title": title,
                "link": link,
                "content": (full_text or rss_summary)[:3000],
            }

            if is_recent:
                articles.append(item)
                count += 1
            elif idx < 2:
                fallback_articles.append(item)

    # Fallback ensures weekend/holiday runs still produce a briefing
    return articles if articles else fallback_articles[:10]


def analyze_articles(articles: List[dict]) -> DailyBriefing:
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

    compiled_input = "\n\n---\n\n".join(
        f"SOURCE: {a['source']}\nTITLE: {a['title']}\nURL: {a['link']}\nCONTENT:\n{a['content']}"
        for a in articles
    )

    prompt = f"""
You are a senior Threat Intelligence & Detection Engineer working with Microsoft Defender for Endpoint (MDE) and Microsoft Sentinel.
Review the cybersecurity news articles below:
1. Merge duplicate stories covering the same vulnerability, malware campaign, or threat actor.
2. Focus on actionable cyber threats (active exploitation, CVEs, ransomware, infostealers, cloud/endpoint attacks). Limit to the top 6-8 most important stories.
3. Extract exact CVEs, MITRE ATT&CK technique IDs (e.g., T1059.001), and any IOCs explicitly present in the text (hashes, IPs, domains, URLs). Never invent IOCs—return an empty list if none are stated.
4. For each story, write a concise, practical Microsoft Defender / Sentinel KQL hunting query relevant to the threat.

ARTICLES:
{compiled_input}
"""

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents=prompt,
        config={
            "response_mime_type": "application/json",
            "response_json_schema": DailyBriefing.model_json_schema(),
        },
    )

    raw_json = (response.text or "").strip()
    raw_json = re.sub(r"^```(?:json)?\s*", "", raw_json)
    raw_json = re.sub(r"\s*```$", "", raw_json)
    return DailyBriefing.model_validate_json(raw_json)


def save_outputs(briefing: DailyBriefing) -> tuple[str, str]:
    os.makedirs("reports", exist_ok=True)
    today = datetime.now(IST).strftime("%Y-%m-%d")
    docx_path = f"reports/Threat_Brief_{today}.docx"
    md_path = f"reports/Threat_Brief_{today}.md"

    # 1. Save Word Document (.docx)
    doc = Document()
    doc.add_heading(f"Daily Cybersecurity Threat Briefing — {today}", level=0)
    doc.add_heading("Executive Overview", level=1)
    doc.add_paragraph(briefing.executive_overview)

    for idx, story in enumerate(briefing.stories, start=1):
        doc.add_heading(f"{idx}. [{story.severity.upper()}] {story.headline}", level=1)
        doc.add_paragraph(story.summary)
        if story.cves:
            doc.add_paragraph(f"CVEs: {', '.join(story.cves)}")
        if story.mitre_techniques:
            doc.add_paragraph(f"MITRE ATT&CK: {', '.join(story.mitre_techniques)}")
        if story.iocs:
            doc.add_paragraph(f"IOCs: {', '.join(story.iocs)}")
        doc.add_paragraph("Starter KQL Hunt:")
        doc.add_paragraph(story.kql_hunting_idea)
        doc.add_paragraph(f"Sources: {', '.join(story.sources)}")

    doc.save(docx_path)

    # 2. Save Markdown Document (.md) for instant reading on GitHub/mobile
    md_lines = [
        f"# Daily Cybersecurity Threat Briefing — {today}",
        "",
        "## Executive Overview",
        briefing.executive_overview,
        "",
    ]
    for idx, story in enumerate(briefing.stories, start=1):
        md_lines.append(f"## {idx}. [{story.severity.upper()}] {story.headline}")
        md_lines.append(story.summary)
        md_lines.append("")
        if story.cves:
            md_lines.append(f"- **CVEs:** {', '.join(story.cves)}")
        if story.mitre_techniques:
            md_lines.append(f"- **MITRE ATT&CK:** {', '.join(story.mitre_techniques)}")
        if story.iocs:
            md_lines.append(f"- **IOCs:** {', '.join(story.iocs)}")
        md_lines.append(f"- **Sources:** {', '.join(story.sources)}")
        md_lines.append("")
        md_lines.append("**Starter KQL Hunt:**")
        md_lines.append("```kql")
        md_lines.append(story.kql_hunting_idea)
        md_lines.append("```")
        md_lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))

    return docx_path, md_path


if __name__ == "__main__":
    print("Fetching latest cybersecurity news feeds...")
    raw_articles = fetch_recent_articles()
    print(f"Collected {len(raw_articles)} articles. Running AI analysis...")
    brief = analyze_articles(raw_articles)
    docx_file, md_file = save_outputs(brief)
    print(f"Done! Saved {len(brief.stories)} merged stories to {docx_file} and {md_file}")

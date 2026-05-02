#!/usr/bin/env python3
"""
RSS Digest: BD signal detection for PE-backed and scaling UK businesses.

Fetches RSS feeds, scores articles against signal keywords, generates an
HTML digest email, and sends it via Resend. Designed for stateless execution
in GitHub Actions.

Usage:
    python digest.py run         # Fetch, score, generate, email
    python digest.py test-feeds  # Test all feed URLs for reachability
    python digest.py preview     # Generate digest, save to file (no email)
    python digest.py test-email  # Send a test email to verify Resend config
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path
from time import mktime
from typing import Any

import feedparser
import jinja2
import requests
import yaml

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_DIR / "config.yaml"
TEMPLATE_DIR = SCRIPT_DIR / "templates"

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


def load_config() -> dict[str, Any]:
    """Load and return the YAML config file."""
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)


# ---------------------------------------------------------------------------
# Feed fetching
# ---------------------------------------------------------------------------

USER_AGENT = "RSSDigest/1.0 (+https://edwardmadden.uk)"


def strip_html(text: str) -> str:
    """Remove HTML tags and decode entities."""
    text = re.sub(r"<[^>]+>", " ", text)
    text = unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def parse_published(entry: dict[str, Any]) -> datetime | None:
    """Extract a timezone-aware datetime from a feed entry, or None."""
    for key in ("published_parsed", "updated_parsed"):
        tp = entry.get(key)
        if tp:
            try:
                dt = datetime.fromtimestamp(mktime(tp), tz=timezone.utc)
                return dt
            except (OverflowError, ValueError, OSError):
                pass
    for key in ("published", "updated"):
        val = entry.get(key)
        if val:
            try:
                dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except (ValueError, TypeError):
                pass
    return None


def extract_summary(entry: dict[str, Any], max_chars: int = 300) -> str:
    """Extract a plain-text summary from a feed entry, max max_chars."""
    raw = ""
    if entry.get("summary"):
        raw = entry["summary"]
    elif entry.get("content"):
        contents = entry["content"]
        if isinstance(contents, list) and contents:
            raw = contents[0].get("value", "")
    elif entry.get("description"):
        raw = entry["description"]
    text = strip_html(raw)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit(" ", 1)[0] + "..."
    return text


def fetch_feeds(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Fetch all configured RSS feeds and return a list of article dicts."""
    feeds = cfg.get("feeds", [])
    settings = cfg.get("settings", {})
    max_age_hours = settings.get("max_article_age_hours", 48)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    articles: list[dict[str, Any]] = []

    for feed_cfg in feeds:
        name = feed_cfg["name"]
        url = feed_cfg["url"]
        category = feed_cfg.get("category", "uncategorised")
        print(f"  Fetching: {name}")

        try:
            parsed = feedparser.parse(url)
            if not parsed.entries and parsed.bozo:
                print(f"    feedparser failed, trying requests fallback...")
                resp = requests.get(
                    url, timeout=15, headers={"User-Agent": USER_AGENT}
                )
                resp.raise_for_status()
                parsed = feedparser.parse(resp.text)
        except Exception as exc:
            print(f"    ERROR: {exc}")
            continue

        if not parsed.entries:
            print(f"    WARNING: no entries found")
            continue

        count = 0
        for entry in parsed.entries:
            link = entry.get("link", "")
            if not link:
                continue

            pub_dt = parse_published(entry)
            if pub_dt and pub_dt < cutoff:
                continue

            title = strip_html(entry.get("title", "(no title)"))
            summary = extract_summary(entry)

            articles.append({
                "id": hashlib.sha256(link.encode("utf-8")).hexdigest()[:16],
                "title": title,
                "link": link,
                "source": name,
                "category": category,
                "published_dt": pub_dt,
                "published_short": pub_dt.strftime("%d %b %Y") if pub_dt else "Unknown",
                "summary": summary,
                "summary_short": (summary[:120] + "...") if len(summary) > 120 else summary,
            })
            count += 1

        print(f"    {count} articles within {max_age_hours}h window")

    return articles


# ---------------------------------------------------------------------------
# Signal scoring
# ---------------------------------------------------------------------------


def score_articles(
    articles: list[dict[str, Any]],
    keywords: dict[str, list[str]],
) -> list[dict[str, Any]]:
    """Score all articles against signal keywords. Mutates and returns list."""
    for article in articles:
        text = f"{article.get('title', '')} {article.get('summary', '')}".lower()
        signal_types: list[str] = []
        total_score = 0

        for signal_type, words in keywords.items():
            matches = 0
            for kw in words:
                if kw.lower() in text:
                    matches += 1
            if matches > 0:
                signal_types.append(signal_type)
                total_score += matches

        has_uk = "uk_relevance" in signal_types
        article["signal_types"] = signal_types
        article["signal_score"] = total_score
        article["is_trigger"] = total_score >= 2 and has_uk

    return articles


# ---------------------------------------------------------------------------
# Digest generation
# ---------------------------------------------------------------------------


def build_digest_context(articles: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the Jinja2 template context from scored articles."""
    now_uk = datetime.now(timezone.utc)
    date_str = now_uk.strftime("%A %d %B %Y")

    trigger_ids: set[str] = set()
    triggers: list[dict[str, Any]] = []
    pe_articles: list[dict[str, Any]] = []
    marketing_articles: list[dict[str, Any]] = []

    sorted_articles = sorted(
        articles, key=lambda x: x.get("signal_score", 0), reverse=True
    )

    for a in sorted_articles:
        if a.get("is_trigger"):
            triggers.append(a)
            trigger_ids.add(a["id"])

    for a in sorted_articles:
        if a["id"] in trigger_ids:
            continue
        cat = a.get("category", "")
        if cat in ("pe_deals", "pe_funding"):
            pe_articles.append(a)
        elif cat == "marketing_leadership":
            marketing_articles.append(a)

    no_articles = len(articles) == 0

    return {
        "date": date_str,
        "total_articles": len(articles),
        "trigger_count": len(triggers),
        "triggers": triggers,
        "pe_articles": pe_articles,
        "marketing_articles": marketing_articles,
        "no_articles": no_articles,
        "generated_at": now_uk.strftime("%H:%M UTC on %d %b %Y"),
    }


def render_digest(context: dict[str, Any]) -> str:
    """Render the digest HTML from the Jinja2 template."""
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,
    )
    template = env.get_template("digest_email.html")
    return template.render(**context)


# ---------------------------------------------------------------------------
# Email delivery (Resend)
# ---------------------------------------------------------------------------


def get_resend_key() -> str | None:
    """Return the Resend API key from environment, or None."""
    key = os.environ.get("RESEND_API_KEY", "").strip()
    return key if key else None


def send_email(cfg: dict[str, Any], subject: str, html: str) -> bool:
    """Send an email via Resend. Returns True on success."""
    import resend

    api_key = get_resend_key()
    if not api_key:
        print("ERROR: RESEND_API_KEY environment variable not set.")
        return False

    resend.api_key = api_key
    settings = cfg.get("settings", {})
    to_address = settings.get("digest_email_to", "signals@edwardmadden.uk")
    from_address = settings.get(
        "digest_email_from", "Edward Madden <diagnostic@edwardmadden.uk>"
    )

    try:
        result = resend.Emails.send({
            "from": from_address,
            "to": [to_address],
            "subject": subject,
            "html": html,
        })
        print(f"  Email sent to {to_address}")
        print(f"  Resend ID: {result.get('id', 'unknown')}")
        return True
    except Exception as exc:
        print(f"ERROR: Resend API call failed: {exc}")
        return False


def build_subject(cfg: dict[str, Any], trigger_count: int) -> str:
    """Build the email subject line."""
    settings = cfg.get("settings", {})
    prefix = settings.get("digest_email_subject_prefix", "BD Signals")
    date_str = datetime.now(timezone.utc).strftime("%d %b %Y")
    trigger_label = "No triggers" if trigger_count == 0 else f"{trigger_count} trigger{'s' if trigger_count != 1 else ''}"
    return f"{prefix} | {date_str} | {trigger_label} found"
# ---------------------------------------------------------------------------
# Notion delivery
# ---------------------------------------------------------------------------


def get_notion_credentials() -> tuple[str | None, str | None]:
    """Return (api_key, database_id) from environment, or (None, None) if missing."""
    api_key = os.environ.get("NOTION_API_KEY", "").strip()
    database_id = os.environ.get("NOTION_RSS_DATABASE_ID", "").strip()
    if not api_key or not database_id:
        return None, None
    return api_key, database_id


def determine_top_signal_type(articles: list[dict[str, Any]]) -> str:
    """Determine which signal type dominated this digest. Returns one of:
    Leadership Change, PE Activity, Funding Round, Mixed.
    """
    counts = {"leadership_change": 0, "pe_activity": 0, "funding_round": 0}
    for a in articles:
        for sig in a.get("signal_types", []):
            if sig in counts:
                counts[sig] += 1

    total = sum(counts.values())
    if total == 0:
        return "Mixed"

    sorted_counts = sorted(counts.items(), key=lambda x: x[1], reverse=True)
    top_count = sorted_counts[0][1]
    second_count = sorted_counts[1][1] if len(sorted_counts) > 1 else 0

    # Mixed if top signal is within 20% of second
    if top_count > 0 and (top_count - second_count) / top_count < 0.2:
        return "Mixed"

    label_map = {
        "leadership_change": "Leadership Change",
        "pe_activity": "PE Activity",
        "funding_round": "Funding Round",
    }
    return label_map.get(sorted_counts[0][0], "Mixed")


def extract_companies(articles: list[dict[str, Any]], max_companies: int = 10) -> str:
    """Extract notable company names from trigger article titles. Returns
    comma-separated list, max 10 unique companies."""
    triggers = [a for a in articles if a.get("is_trigger")]
    companies: list[str] = []
    seen: set[str] = set()

    for a in triggers:
        title = a.get("title", "")
        # Capture sequences of capitalised words (likely company names)
        candidates = re.findall(r"\b[A-Z][a-zA-Z0-9&\-]+(?:\s+[A-Z][a-zA-Z0-9&\-]+)*\b", title)
        for c in candidates:
            if len(c) < 3 or c.lower() in seen:
                continue
            # Skip very common words that match the pattern
            if c.lower() in {"the", "a", "an", "uk", "london"}:
                continue
            companies.append(c)
            seen.add(c.lower())
            if len(companies) >= max_companies:
                return ", ".join(companies)

    return ", ".join(companies)


def build_notion_blocks(context: dict[str, Any]) -> list[dict[str, Any]]:
    """Build Notion content blocks for the digest page body."""
    blocks: list[dict[str, Any]] = []

    # Summary heading
    blocks.append({
        "object": "block",
        "type": "heading_2",
        "heading_2": {
            "rich_text": [{"type": "text", "text": {"content": "Summary"}}]
        }
    })

    summary_text = (
        f"{context['total_articles']} articles fetched. "
        f"{context['trigger_count']} BD triggers identified. "
        f"Generated {context['generated_at']}."
    )
    blocks.append({
        "object": "block",
        "type": "paragraph",
        "paragraph": {
            "rich_text": [{"type": "text", "text": {"content": summary_text}}]
        }
    })

    blocks.append({"object": "block", "type": "divider", "divider": {}})

    # Triggers section
    if context.get("triggers"):
        blocks.append({
            "object": "block",
            "type": "heading_2",
            "heading_2": {
                "rich_text": [{"type": "text", "text": {"content": "BD Triggers"}}]
            }
        })
        for a in context["triggers"]:
            blocks.append(_article_block(a))
        blocks.append({"object": "block", "type": "divider", "divider": {}})

    # PE articles
    if context.get("pe_articles"):
        blocks.append({
            "object": "block",
            "type": "heading_2",
            "heading_2": {
                "rich_text": [{"type": "text", "text": {"content": "PE & Deals"}}]
            }
        })
        for a in context["pe_articles"][:30]:
            blocks.append(_article_block(a))
        blocks.append({"object": "block", "type": "divider", "divider": {}})

    # Marketing leadership articles
    if context.get("marketing_articles"):
        blocks.append({
            "object": "block",
            "type": "heading_2",
            "heading_2": {
                "rich_text": [{"type": "text", "text": {"content": "Marketing Leadership"}}]
            }
        })
        for a in context["marketing_articles"][:30]:
            blocks.append(_article_block(a))

    return blocks


def _article_block(article: dict[str, Any]) -> dict[str, Any]:
    """Build a single bulleted_list_item block for an article."""
    title = article.get("title", "(no title)")
    source = article.get("source", "")
    pub = article.get("published_short", "")
    link = article.get("link", "")
    signals = ", ".join(article.get("signal_types", []))

    rich_text = [
        {"type": "text", "text": {"content": title, "link": {"url": link}}},
        {"type": "text", "text": {"content": f" | {source}"}},
    ]
    if pub:
        rich_text.append({"type": "text", "text": {"content": f" | {pub}"}})
    if signals:
        rich_text.append({"type": "text", "text": {"content": f" | signals: {signals}"}})

    return {
        "object": "block",
        "type": "bulleted_list_item",
        "bulleted_list_item": {"rich_text": rich_text}
    }


def send_to_notion(cfg: dict[str, Any], context: dict[str, Any], articles: list[dict[str, Any]]) -> bool:
    """Create a new entry in the Daily RSS Digests Notion database.
    Returns True on success, False on failure (but never raises)."""
    api_key, database_id = get_notion_credentials()
    if not api_key or not database_id:
        print("  Notion credentials not set. Skipping Notion writeback.")
        return False

    date_str = datetime.now(timezone.utc).strftime("%d/%m/%Y")
    top_signal = determine_top_signal_type(articles)
    companies = extract_companies(articles)
    trigger_count = context.get("trigger_count", 0)

    payload = {
        "parent": {"database_id": database_id},
        "properties": {
            "Date": {
                "title": [{"type": "text", "text": {"content": date_str}}]
            },
            "Article Count": {"number": context.get("total_articles", 0)},
            "Signal Articles": {"number": trigger_count},
            "Top Signal Type": {"select": {"name": top_signal}},
            "Status": {"select": {"name": "New"}},
            "Notable Companies": {
                "rich_text": [{"type": "text", "text": {"content": companies}}]
            }
        },
        "children": build_notion_blocks(context)
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Notion-Version": "2022-06-28"
    }

    try:
        resp = requests.post(
            "https://api.notion.com/v1/pages",
            headers=headers,
            json=payload,
            timeout=30
        )
        if resp.status_code == 200:
            page_url = resp.json().get("url", "(URL not in response)")
            print(f"  Notion page created: {page_url}")
            return True
        else:
            print(f"  ERROR: Notion API returned {resp.status_code}")
            print(f"  Response: {resp.text[:500]}")
            return False
    except Exception as exc:
        print(f"  ERROR: Notion API call failed: {exc}")
        return False

# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------


def cmd_run(cfg: dict[str, Any], output_mode: str = "email") -> None:
    """Full pipeline: fetch, score, digest, then deliver via email and/or Notion.

    output_mode: 'email' (default), 'notion', or 'both'.
    """
    print("Fetching feeds...")
    articles = fetch_feeds(cfg)
    print(f"\n  Total articles: {len(articles)}")

    keywords = cfg.get("signal_keywords", {})
    articles = score_articles(articles, keywords)
    triggers = [a for a in articles if a.get("is_trigger")]
    print(f"  BD triggers: {len(triggers)}")

    print("\nGenerating digest...")
    context = build_digest_context(articles)
    html = render_digest(context)

    if not articles:
        html_fallback = (
            "<html><body><div style='max-width:640px;margin:0 auto;padding:40px;"
            "font-family:Arial,sans-serif;color:#1B2A4A;text-align:center;'>"
            "<h2>BD Signal Digest</h2>"
            "<p>No articles found in the last 48 hours. Feed URLs may need checking.</p>"
            "</div></body></html>"
        )
        html = html_fallback

    subject = build_subject(cfg, len(triggers))
    print(f"  Subject: {subject}")

    email_success = True
    notion_success = True

    if output_mode in ("email", "both"):
        print("\nSending email...")
        email_success = send_email(cfg, subject, html)

    if output_mode in ("notion", "both"):
        print("\nWriting to Notion...")
        notion_success = send_to_notion(cfg, context, articles)

    # Only fail the run if the requested outputs all failed
    if output_mode == "email" and not email_success:
        sys.exit(1)
    if output_mode == "notion" and not notion_success:
        sys.exit(1)
    if output_mode == "both" and not email_success and not notion_success:
        sys.exit(1)

    print("\nDone.")

def cmd_preview(cfg: dict[str, Any]) -> None:
    """Fetch, score, generate digest, save to local file (no email)."""
    print("Fetching feeds...")
    articles = fetch_feeds(cfg)
    print(f"\n  Total articles: {len(articles)}")

    keywords = cfg.get("signal_keywords", {})
    articles = score_articles(articles, keywords)
    triggers = [a for a in articles if a.get("is_trigger")]
    print(f"  BD triggers: {len(triggers)}")

    print("\nGenerating digest...")
    context = build_digest_context(articles)
    html = render_digest(context)

    output_path = SCRIPT_DIR / "preview.html"
    output_path.write_text(html, encoding="utf-8")
    print(f"  Preview saved to: {output_path}")
    print(f"  Subject would be: {build_subject(cfg, len(triggers))}")


def cmd_test_feeds(cfg: dict[str, Any]) -> None:
    """Test all feed URLs and report reachability."""
    feeds = cfg.get("feeds", [])
    print(f"\nTesting {len(feeds)} feeds...\n")
    live = 0
    dead = 0

    for feed_cfg in feeds:
        name = feed_cfg["name"]
        url = feed_cfg["url"]
        try:
            resp = requests.get(
                url, timeout=15, headers={"User-Agent": USER_AGENT}
            )
            parsed = feedparser.parse(resp.text)
            entry_count = len(parsed.entries)
            if resp.status_code == 200 and entry_count > 0:
                print(f"  LIVE  {name}: {url} ({entry_count} entries)")
                live += 1
            elif resp.status_code == 200:
                print(f"  WARN  {name}: {url} (HTTP 200 but {entry_count} entries)")
                live += 1
            else:
                print(f"  DEAD  {name}: {url} (HTTP {resp.status_code})")
                dead += 1
        except Exception as exc:
            print(f"  DEAD  {name}: {url} ({exc})")
            dead += 1

    print(f"\nResults: {live} live, {dead} dead out of {len(feeds)} feeds")


def cmd_test_email(cfg: dict[str, Any]) -> None:
    """Send a short test email to verify Resend configuration."""
    if not get_resend_key():
        print("\nRESEND_API_KEY not set. To configure:\n")
        print('  export RESEND_API_KEY="re_xxxxxxxxxxxx"')
        print("\nGet your key from https://resend.com/api-keys")
        return

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html = (
        "<div style='font-family:Arial,sans-serif;max-width:500px;"
        "margin:0 auto;padding:20px;'>"
        "<h2 style='color:#1B2A4A;'>RSS Digest: Test Email</h2>"
        "<p>If you received this, Resend delivery is working correctly.</p>"
        f"<p style='color:#555;font-size:13px;'>Sent at {now}</p>"
        "</div>"
    )

    settings = cfg.get("settings", {})
    to_addr = settings.get("digest_email_to", "signals@edwardmadden.uk")
    success = send_email(cfg, f"RSS Digest - Test Email ({now})", html)
    if success:
        print(f"\nTest email sent to {to_addr}")
    else:
        print("\nTest email failed.")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def parse_output_mode(args: list[str]) -> str:
    """Parse --output flag from args. Returns 'email', 'notion', or 'both'.
    Defaults to 'email' if flag not present or invalid."""
    if "--output" in args:
        idx = args.index("--output")
        if idx + 1 < len(args):
            value = args[idx + 1].lower()
            if value in ("email", "notion", "both"):
                return value
    return "email"


def main() -> None:
    """CLI entry point."""
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    command = sys.argv[1].lower()
    cfg = load_config()
    output_mode = parse_output_mode(sys.argv)

    commands: dict[str, Any] = {
        "run": lambda: cmd_run(cfg, output_mode=output_mode),
        "preview": lambda: cmd_preview(cfg),
        "test-feeds": lambda: cmd_test_feeds(cfg),
        "test-email": lambda: cmd_test_email(cfg),
    }

    if command not in commands:
        print(f"Unknown command: {command}")
        print(__doc__)
        sys.exit(1)

    commands[command]()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Check the upstream sources secret-guard depends on for change since the last review.

Development tool, not shipped with the plugin. Reads `dev/sources.json`, fetches
each source over plain HTTPS (standard library `urllib`, no credentials), compares
what it sees with `dev/sources.lock.json`, and when anything moved writes
`dev/delta-YYYY-MM-DD.md` saying what moved and which `docs/verified.md` entries
to re-check.

    python3 dev/check_sources.py [--tier N] [--only TEXT] [--update] [--offline] [--timeout S]

What is compared, by source type:

  docs-page   a Claude Code docs page in Markdown. The text is normalised
              (whitespace, emphasis marks and code-fence attributes removed), then
              hashed per section, so the delta names the headings that changed and a
              reflowed paragraph does not count as a change.
  html-page   an HTML page: scripts, styles and tags are stripped, entities decoded
              and whitespace collapsed before hashing.
  feed        an Atom or RSS feed (GitHub releases or commits): the newest entry title.
  changelog   the Claude Code changelog page: the newest version heading; the delta
              lists the new entries that mention hooks, permissions, the sandbox,
              plugins, settings or credentials.

`--update` writes what was seen into the lock: run it after the delta has been
worked through (see docs/improvement-loop.md). A source seen for the first time is
added to the lock without `--update` and is not counted as a change.
`--offline` fetches nothing: it validates sources.json and the lock and exits 0,
for tests and for checking an edit to sources.json.

Requests send a generic User-Agent and nothing else. Nothing outside `dev/` is written.

Exit codes: 0 nothing moved (or --offline), 1 something moved, 2 usage error or an
invalid sources.json, 3 nothing moved but at least one source could not be fetched.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

DEV = Path(__file__).resolve().parent
SOURCES = DEV / "sources.json"
LOCK = DEV / "sources.lock.json"
LOCK_SCHEMA = "secret-guard.sources-lock/1"
#: Generic on purpose: no project, person or contact details leave this machine.
USER_AGENT = "source-watch/1.0 (python-urllib)"
TYPES = ("docs-page", "html-page", "feed", "changelog")
ATOM = "{http://www.w3.org/2005/Atom}"
#: Changelog lines worth reading for this plugin.
RELEVANT = re.compile(
    r"hook|permission|deny|sandbox|plugin|managed|credential|secret|token|\benv\b|@-?mention|allowManaged",
    re.I,
)
MAX_SECTION_LINES = 25
MAX_CHANGELOG_LINES = 40


# -- validation ------------------------------------------------------------------------


def load_sources(path: Path = SOURCES) -> list:
    """Return the source list, or raise ValueError naming the first problem."""
    data = json.loads(path.read_text(encoding="utf-8"))
    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("sources.json needs a non-empty `sources` list")
    seen = set()
    for i, src in enumerate(sources):
        where = f"sources[{i}]"
        for key in ("name", "tier", "type", "url"):
            if key not in src:
                raise ValueError(f"{where}: missing `{key}`")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(src["name"])):
            raise ValueError(f"{where}: `name` must be lowercase letters, digits and dashes")
        if src["name"] in seen:
            raise ValueError(f"{where}: duplicate name {src['name']}")
        seen.add(src["name"])
        if src["tier"] not in (1, 2, 3):
            raise ValueError(f"{where}: `tier` must be 1, 2 or 3")
        if src["type"] not in TYPES:
            raise ValueError(f"{where}: `type` must be one of {', '.join(TYPES)}")
        if not str(src["url"]).startswith("https://"):
            raise ValueError(f"{where}: only https URLs are fetched")
    return sources


def load_lock(path: Path = LOCK) -> dict:
    if not path.is_file():
        return {"schema": LOCK_SCHEMA, "observed": {}}
    lock = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(lock.get("observed"), dict):
        raise ValueError(f"{path.name}: `observed` must be an object")
    lock.setdefault("schema", LOCK_SCHEMA)
    return lock


# -- normalising and hashing -------------------------------------------------------------


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def normalise_markdown(text: str) -> str:
    """Drop what changes without changing meaning: line breaks, spacing, emphasis, fence attributes."""
    text = re.sub(r"^(\s*```[A-Za-z0-9_+-]*).*$", r"\1", text, flags=re.M)  # ```json theme={null}
    text = re.sub(r"[*_`]+", "", text)
    return re.sub(r"\s+", " ", text).strip()


def normalise_html(text: str) -> str:
    text = re.sub(r"(?is)<(script|style|noscript)\b.*?</\1>", " ", text)
    text = re.sub(r"(?s)<!--.*?-->", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def markdown_sections(text: str) -> dict:
    """Map each heading (outside code fences) to the hash of its normalised section."""
    sections = {}
    heading = "(top)"
    body = []
    fence = False

    def close():
        key = heading
        n = 2
        while key in sections:
            key = f"{heading} [{n}]"
            n += 1
        sections[key] = digest(normalise_markdown("\n".join(body)))

    for line in text.replace("\r\n", "\n").split("\n"):
        if line.lstrip().startswith("```"):
            fence = not fence
        if not fence and re.match(r"^#{1,6} ", line):
            close()
            heading = re.sub(r"[*_`]+", "", line.strip())
            body = []
        else:
            body.append(line)
    close()
    return sections


def newest_feed_entry(body: bytes):
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    for entry in root.findall(f"{ATOM}entry"):
        title = (entry.findtext(f"{ATOM}title") or "").strip()
        link = entry.find(f"{ATOM}link")
        return {
            "title": title,
            "updated": (entry.findtext(f"{ATOM}updated") or "").strip(),
            "link": link.get("href", "") if link is not None else "",
        }
    for item in root.findall(".//item"):
        return {
            "title": (item.findtext("title") or "").strip(),
            "updated": (item.findtext("pubDate") or "").strip(),
            "link": (item.findtext("link") or "").strip(),
        }
    return None


VERSION_LINE = re.compile(r"^\*\*(\d+\.\d+\.\d+)\*\*\s*$|^#{1,3} \[?(\d+\.\d+\.\d+)\]?")


def changelog_entries(text: str) -> list:
    """[(version, [lines])] newest first, from the Claude Code changelog page."""
    entries = []
    current = None
    for line in text.replace("\r\n", "\n").split("\n"):
        match = VERSION_LINE.match(line.strip())
        if match:
            current = (match.group(1) or match.group(2), [])
            entries.append(current)
        elif current is not None and line.strip().startswith(("*", "-")):
            current[1].append(line.strip().lstrip("*- ").strip())
    return entries


# -- fetching and comparing ----------------------------------------------------------------


def fetch(url: str, timeout: float):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (https only, checked)
            return response.read()
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        return exc


def observe(source: dict, timeout: float) -> dict:
    body = fetch(source["url"], timeout)
    if isinstance(body, Exception):
        return {"error": f"fetch failed: {body}"}
    kind = source["type"]
    text = body.decode("utf-8", errors="replace")
    if kind == "feed":
        entry = newest_feed_entry(body)
        return {"newest": entry} if entry else {"error": "no feed entries"}
    if kind == "changelog":
        entries = changelog_entries(text)
        if not entries:
            return {"error": "no version headings found"}
        newest = {"newest": entries[0][0], "sha256": digest(normalise_markdown("\n".join(entries[0][1])))}
        newest["_entries"] = entries  # used by compare(), never written to the lock
        return newest
    if kind == "html-page":
        return {"sha256": digest(normalise_html(text)), "bytes": len(body)}
    sections = markdown_sections(text)
    return {"sha256": digest(normalise_markdown(text)), "bytes": len(body), "sections": sections}


def compare(source: dict, old, new: dict) -> list:
    """Lines describing what moved; [] when nothing did."""
    if "newest" in new and source["type"] == "feed":
        before = (old.get("newest") or {}).get("title")
        after = new["newest"]["title"]
        if before != after:
            return [f"newest entry: {before or '?'} -> {after} ({new['newest']['updated']})", new["newest"]["link"]]
        return []
    if source["type"] == "changelog":
        if old.get("newest") == new["newest"] and old.get("sha256") == new["sha256"]:
            return []
        lines = [f"newest version: {old.get('newest', '?')} -> {new['newest']}"]
        relevant = []
        for version, items in new.get("_entries", []):
            if version == old.get("newest"):
                break
            relevant.extend(f"{version}: {item}" for item in items if RELEVANT.search(item))
        if relevant:
            lines.append(f"relevant new entries ({len(relevant)}):")
            lines.extend(f"  - {item}" for item in relevant[:MAX_CHANGELOG_LINES])
            if len(relevant) > MAX_CHANGELOG_LINES:
                lines.append(f"  - ... and {len(relevant) - MAX_CHANGELOG_LINES} more")
        return lines
    if old.get("sha256") == new.get("sha256"):
        return []
    lines = [f"content changed ({old.get('bytes', '?')} -> {new.get('bytes', '?')} bytes)"]
    if "sections" in new:
        before, after = old.get("sections") or {}, new["sections"]
        changed = [h for h in after if h in before and before[h] != after[h]]
        added = [h for h in after if h not in before]
        removed = [h for h in before if h not in after]
        for label, items in (("changed", changed), ("added", added), ("removed", removed)):
            for heading in items[:MAX_SECTION_LINES]:
                lines.append(f"{label}: {heading}")
            if len(items) > MAX_SECTION_LINES:
                lines.append(f"{label}: ... and {len(items) - MAX_SECTION_LINES} more")
    return lines


# -- main ----------------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tier", type=int, choices=(1, 2, 3), help="check tiers up to and including N")
    parser.add_argument("--only", help="check only sources whose name contains TEXT")
    parser.add_argument("--update", action="store_true", help="write what was seen into the lock")
    parser.add_argument("--offline", action="store_true", help="fetch nothing; validate the files and exit 0")
    parser.add_argument("--timeout", type=float, default=30.0, help="seconds per request (default 30)")
    args = parser.parse_args(argv)

    try:
        sources = load_sources()
        lock = load_lock()
    except (OSError, ValueError) as exc:
        print(f"check_sources: {exc}", file=sys.stderr)
        return 2
    observed = lock["observed"]

    if args.offline:
        known = sum(1 for s in sources if s["name"] in observed)
        print(f"offline: {len(sources)} sources valid, {known} in {LOCK.name}; nothing fetched")
        return 0

    selected = [
        s for s in sources if (not args.tier or s["tier"] <= args.tier) and (not args.only or args.only in s["name"])
    ]
    today = date.today().isoformat()
    report = [
        f"# Upstream sources changed: {today}",
        "",
        f"`python3 dev/check_sources.py` checked {len(selected)} source(s) against `dev/{LOCK.name}`.",
        "Work through each CHANGED entry as docs/improvement-loop.md describes, then run",
        "`python3 dev/check_sources.py --update` and commit the lock.",
        "",
    ]
    changed, failed, first = 0, 0, 0
    for source in selected:
        print(f"- {source['name']}", flush=True)
        new = observe(source, args.timeout)
        new["checked"] = time.strftime("%Y-%m-%d")
        old = observed.get(source["name"])
        if "error" in new:
            failed += 1
            status, lines = "COULD NOT CHECK", [new["error"]]
        elif old is None or "error" in old:
            first += 1
            status, lines = "first observation", []
        else:
            lines = compare(source, old, new)
            status = "CHANGED" if lines else "ok"
            changed += 1 if lines else 0
        print(f"  {status}", flush=True)
        if status in ("CHANGED", "COULD NOT CHECK"):
            report.append(f"## {source['name']} (tier {source['tier']}): {status}")
            report.append("")
            report.append(f"- {source['url']}")
            report.extend(f"- {line}" if not line.startswith("  ") else line for line in lines)
            if source.get("verified"):
                report.append(f"- re-check docs/verified.md: {', '.join(source['verified'])}")
            if source.get("notes"):
                report.append(f"- note: {source['notes']}")
            report.append("")
        new.pop("_entries", None)
        if "error" not in new and (args.update or old is None or "error" in old):
            observed[source["name"]] = new

    if changed or failed:
        out = DEV / f"delta-{today}.md"
        out.write_text("\n".join(report).rstrip() + "\n", encoding="utf-8")
        print(f"report: {out}")
    if args.update or first:
        lock["schema"] = LOCK_SCHEMA
        lock["observed"] = dict(sorted(observed.items()))
        LOCK.write_text(json.dumps(lock, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"changed: {changed}   could not check: {failed}   first seen: {first}")
    if changed:
        return 1
    return 3 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

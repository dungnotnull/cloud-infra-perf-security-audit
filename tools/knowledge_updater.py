'''Update SECOND-KNOWLEDGE-BRAIN.md with deduplicated cloud security/cost findings.

Uses `crawl4ai` when available; otherwise falls back to standard-library urllib +
html.parser so the pipeline still works in air-gapped or low-dependency environments.

Run: python tools/knowledge_updater.py [--dry-run]
Schedule: weekly cron.
'''
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html.parser
import logging
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request
from typing import List, Optional

LOGGER = logging.getLogger('knowledge_updater')

DEFAULT_TIMEOUT = 15
MAX_RETRIES = 2
BRAIN = pathlib.Path(__file__).resolve().parent.parent / 'SECOND-KNOWLEDGE-BRAIN.md'

SOURCES = [
    {'name': 'AWS Well-Architected', 'url': 'https://aws.amazon.com/architecture/well-architected/'},
    {'name': 'Azure Well-Architected', 'url': 'https://learn.microsoft.com/azure/well-architected/'},
    {'name': 'GCP Architecture Framework', 'url': 'https://cloud.google.com/architecture/framework'},
    {'name': 'CIS Benchmarks', 'url': 'https://www.cisecurity.org/cis-benchmarks'},
    {'name': 'FinOps Foundation', 'url': 'https://www.finops.org/'},
]

KEYWORDS = [
    'well-architected',
    'cis',
    'cloud',
    'iam',
    'encryption',
    'cost',
    'finops',
    'reliability',
    'autoscaling',
    'security',
    'misconfiguration',
    'zero trust',
]


class _TextExtractor(html.parser.HTMLParser):
    '''Collect visible text and heading text from an HTML document.'''

    def __init__(self) -> None:
        super().__init__()
        self._text: List[str] = []
        self._heading: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        if tag in {'script', 'style', 'nav', 'footer', 'header'}:
            self._skip += 1
        if tag in {'h1', 'h2', 'h3'}:
            self._heading.append('')

    def handle_endtag(self, tag: str) -> None:
        if tag in {'script', 'style', 'nav', 'footer', 'header'}:
            self._skip -= 1
        if tag in {'h1', 'h2', 'h3'} and self._heading:
            heading = self._heading.pop().strip()
            if heading:
                self._text.append(heading)

    def handle_data(self, data: str) -> None:
        if self._skip > 0:
            return
        if self._heading:
            self._heading[-1] += data
        stripped = data.strip()
        if stripped:
            self._text.append(stripped)

    def text(self) -> str:
        return ' '.join(self._text)


def _extract_lines(html: str) -> List[str]:
    extractor = _TextExtractor()
    try:
        extractor.feed(html)
    except Exception as exc:
        LOGGER.warning('HTML parse failed: %s', exc)
    text = extractor.text()
    sentences = re.split(r'(?<=[.!?])\s+', text)
    return [s.strip() for s in sentences if s.strip()]


def _fetch_url(url: str) -> Optional[str]:
    headers = {
        'User-Agent': 'cloud-infra-perf-security-audit-knowledge-updater/0.1.0 (+https://github.com/example/repo)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    }
    for attempt in range(MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT) as resp:
                return resp.read().decode('utf-8', errors='replace')
        except urllib.error.HTTPError as exc:
            if exc.code == 403:
                LOGGER.warning('Access denied for %s; skipping.', url)
                return None
            LOGGER.warning('HTTP error fetching %s: %s (attempt %d)', url, exc, attempt + 1)
        except Exception as exc:
            LOGGER.warning('Fetch error for %s: %s (attempt %d)', url, exc, attempt + 1)
        if attempt < MAX_RETRIES:
            time.sleep(2 ** attempt)
    return None


# Detect optional crawl4ai capability once at import time.
def _get_crawl4ai_crawler():
    try:
        from crawl4ai import WebCrawler  # type: ignore
        return WebCrawler
    except Exception:
        pass
    try:
        from crawl4ai import AsyncWebCrawler, BrowserConfig, CrawlerRunConfig  # type: ignore
        return (AsyncWebCrawler, BrowserConfig, CrawlerRunConfig)
    except Exception:
        return None


_CRAWL4AI = _get_crawl4ai_crawler()


def _fetch_with_crawl4ai(source: dict) -> List[dict]:
    '''Collect entries using crawl4ai when a supported API is available.'''
    if _CRAWL4AI is None:
        return []
    try:
        if isinstance(_CRAWL4AI, tuple):
            AsyncWebCrawler, BrowserConfig, CrawlerRunConfig = _CRAWL4AI
            import asyncio

            async def _run():
                browser_config = BrowserConfig(headless=True, verbose=False)
                run_config = CrawlerRunConfig(markdown_generator=True)
                async with AsyncWebCrawler(config=browser_config) as crawler:
                    result = await crawler.arun(source['url'], config=run_config)
                    return getattr(result, 'markdown', '') or ''

            text = asyncio.run(_run())
        else:
            crawler = _CRAWL4AI()
            crawler.warmup()
            result = crawler.run(url=source['url'])
            text = getattr(result, 'markdown', '') or ''
    except Exception as exc:
        LOGGER.debug('crawl4ai failed for %s: %s', source['name'], exc)
        return []
    return _extract_entries(text, source)


def _extract_entries(text: str, source: dict) -> List[dict]:
    out: List[dict] = []
    for line in text.splitlines():
        t = line.strip('#* -').strip()
        if 20 < len(t) < 240 and any(k in t.lower() for k in KEYWORDS):
            out.append({'title': t, 'source': source['name'], 'url': source['url']})
    return out


def fetch(source: dict) -> List[dict]:
    '''Collect candidate entries from a single source.'''
    entries = _fetch_with_crawl4ai(source)
    if entries:
        return entries
    html = _fetch_url(source['url'])
    if html is None:
        return []
    lines = _extract_lines(html)
    return _extract_entries('\n'.join(lines), source)


def score_entry(entry: dict) -> int:
    '''Simple relevance score: count of keyword hits.'''
    return sum(k in entry['title'].lower() for k in KEYWORDS)


def existing_hashes(text: str) -> set:
    return set(re.findall(r'<!--h:([0-9a-f]{12})-->', text))


def entry_hash(entry: dict) -> str:
    return hashlib.sha1((entry['url'] + entry['title']).encode()).hexdigest()[:12]


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')
    ap = argparse.ArgumentParser(description='Update SECOND-KNOWLEDGE-BRAIN.md.')
    ap.add_argument('--dry-run', action='store_true', help='Print entries without writing.')
    ap.add_argument('--brain', type=pathlib.Path, help='Override brain file path.')
    args = ap.parse_args(argv)

    brain_path = args.brain or BRAIN
    brain = brain_path.read_text(encoding='utf-8') if brain_path.exists() else ''
    seen = existing_hashes(brain)

    collected: List[dict] = []
    for source in SOURCES:
        try:
            collected.extend(fetch(source))
        except Exception as exc:
            LOGGER.error('Failed to fetch %s: %s', source['name'], exc)

    if not collected:
        # When all network paths fail, append a single offline note so the log stays honest.
        today = dt.date.today().isoformat()
        h = hashlib.sha1(('offline' + today).encode()).hexdigest()[:12]
        if h not in seen:
            collected.append({
                'title': 'Knowledge update ran offline - no new sources reachable',
                'source': 'local',
                'url': 'https://offline/',
            })

    collected.sort(key=score_entry, reverse=True)
    today = dt.date.today().isoformat()
    lines = []
    for entry in collected:
        h = entry_hash(entry)
        if h in seen:
            continue
        seen.add(h)
        lines.append(
            f"- [{today}] {entry['title']} - {entry['source']} - {entry['url']} <!--h:{h}--\>"
        )

    if not lines:
        LOGGER.info('No new entries.')
        return 0

    block = f'\n### Auto-update {today}\n' + '\n'.join(lines) + '\n'
    if args.dry_run:
        print(block)
        return 0

    with brain_path.open('a', encoding='utf-8') as fh:
        fh.write(block)
    LOGGER.info('Appended %d entries to %s.', len(lines), brain_path)
    return 0


if __name__ == '__main__':
    sys.exit(main())

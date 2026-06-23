'''Unit tests for knowledge_updater.py without hitting the network.'''
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'tools'))

import knowledge_updater as ku


class TestKnowledgeUpdater(unittest.TestCase):
    def test_existing_hashes(self):
        text = '<!--h:abc123def456--> <!--h:789012abcdef-->'
        self.assertEqual(ku.existing_hashes(text), {'abc123def456', '789012abcdef'})

    def test_entry_hash_stable(self):
        e = {'url': 'https://example.com/a', 'title': 'Foo bar'}
        h1 = ku.entry_hash(e)
        h2 = ku.entry_hash(e)
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 12)

    def test_extract_entries_filters_by_keywords(self):
        text = '\n'.join([
            'A short line.',
            'AWS Well-Architected security update for cloud IAM encryption in 2026.',
            'Another irrelevant sentence that has nothing to do with the topic at hand.',
        ])
        source = {'name': 'Test', 'url': 'https://example.com'}
        entries = ku._extract_entries(text, source)
        self.assertEqual(len(entries), 1)
        self.assertIn('security', entries[0]['title'])

    def test_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / 'BRAIN.md'
            brain.write_text('# Empty\n', encoding='utf-8')
            # Force offline path by providing no real sources; stub fetch to return one entry.
            original_fetch = ku.fetch
            try:
                ku.fetch = lambda source: [{'title': 'Offline stub', 'source': 'local', 'url': 'https://offline/'}]
                ku.main(['--dry-run', '--brain', str(brain)])
                self.assertEqual(brain.read_text(encoding='utf-8'), '# Empty\n')
            finally:
                ku.fetch = original_fetch

    def test_write_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / 'BRAIN.md'
            brain.write_text('# Empty\n', encoding='utf-8')
            original_fetch = ku.fetch
            try:
                ku.fetch = lambda source: [{'title': 'Cloud IAM misconfiguration', 'source': 'local', 'url': 'https://offline/unique'}]
                rc = ku.main(['--brain', str(brain)])
                self.assertEqual(rc, 0)
                content = brain.read_text(encoding='utf-8')
                self.assertIn('Auto-update', content)
                self.assertIn('Cloud IAM misconfiguration', content)
                # Second run with same entry should append nothing new.
                rc2 = ku.main(['--brain', str(brain)])
                self.assertEqual(rc2, 0)
            finally:
                ku.fetch = original_fetch


if __name__ == '__main__':
    unittest.main()

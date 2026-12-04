"""Regression checks for the clean-release evidence and file permissions."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import common
from evidence_summary import render


class PublishedViews(unittest.TestCase):
    def manifest(self, base, name, views, capture_id):
        capture = base / 'screenshots' / ('dashboard-capture-' + capture_id * 32)
        capture.mkdir(parents=True)
        rows = []
        for view in views:
            path = capture / (view + '.png')
            # Hash-test bytes only, not a real screenshot or published evidence.
            path.write_bytes(view.encode())
            rows.append({'view': view, 'file': str(path.relative_to(base)),
                         'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
        data = dict(schema=1, kind='dashboard-browser', status='pass', scope='test',
                    recorded_at_utc='2026-12-04T18:00:00Z', tls_verified=True,
                    authenticated=True, wazuh_version='4.14.11', views=views,
                    screenshots=rows, elapsed_seconds=1)
        (base / name).write_text(json.dumps(data))
        return capture

    def test_both_manifests_count_distinct_views(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.manifest(base, 'dashboard-browser-summary.json',
                          ['overview', 'threat-hunting', 'file-integrity', 'configuration-assessment'], 'a')
            self.manifest(base, 'dashboard-security-views-summary.json',
                          ['mitre-attack', 'vulnerability-detection'], 'b')
            result = render(base)
            self.assertIn('6 distinct authenticated screenshot view(s)', result)
            self.assertIn('[dashboard-security-views-summary.json]', result)

    def test_corrupted_supplemental_does_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.manifest(base, 'dashboard-browser-summary.json', ['overview'], 'a')
            capture = self.manifest(base, 'dashboard-security-views-summary.json', ['mitre-attack'], 'b')
            (capture / 'mitre-attack.png').write_bytes(b'changed')
            result = render(base)
            self.assertIn('Supplemental security dashboard screenshots | Pending', result)
            self.assertIn('1 distinct authenticated screenshot view(s)', result)

    def test_duplicate_views_not_counted_twice(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self.manifest(base, 'dashboard-browser-summary.json', ['overview'], 'a')
            self.manifest(base, 'dashboard-security-views-summary.json', ['overview'], 'b')
            self.assertIn('1 distinct authenticated screenshot view(s)', render(base))


class PrivateReports(unittest.TestCase):
    def test_report_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / 'evidence' / 'raw'
            raw.mkdir(parents=True)
            raw.chmod(0o755)
            old_umask = os.umask(0)
            try:
                with patch.object(common, 'ROOT', root), patch.object(common, 'RAW', raw):
                    path = common.report('fixture', {'status': 'test'})
                self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            finally:
                os.umask(old_umask)

    def test_raw_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / 'target'
            target.mkdir()
            raw = base / 'raw'
            raw.symlink_to(target, target_is_directory=True)
            with patch.object(common, 'RAW', raw):
                with self.assertRaises(ValueError):
                    common.private_raw()


if __name__ == '__main__':
    unittest.main()

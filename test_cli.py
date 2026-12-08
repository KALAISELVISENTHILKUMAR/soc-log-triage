import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent


def run(path, *args):
    return subprocess.run([sys.executable, str(ROOT / "triage.py"), str(path), *args],
                          capture_output=True, text=True)


class TriageTest(unittest.TestCase):
    def test_fixture_reports_original_evidence_lines(self):
        result = run(ROOT / "auth.jsonl")
        self.assertEqual(result.returncode, 1, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["events_reviewed"], 5)
        finding, = output["findings"]
        self.assertEqual(finding["evidence_lines"], [1, 2, 4, 3])
        self.assertEqual(finding["disposition"], "needs_review")

    def test_tighter_window_suppresses_finding(self):
        result = run(ROOT / "auth.jsonl", "--window-minutes", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["findings"], [])

    def test_threshold_is_configurable(self):
        result = run(ROOT / "auth.jsonl", "--threshold", "4")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_record_fails_without_worksheet(self):
        with tempfile.TemporaryDirectory() as area:
            file = Path(area) / "bad.jsonl"
            file.write_text('{"timestamp":"2026-01-01T10:01:00Z"}\n')
            result = run(file)
        self.assertEqual(result.returncode, 2)
        self.assertIn("line 1", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_unavailable_input_is_clear_error(self):
        result = run(ROOT / "nonexistent.jsonl")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Input error", result.stderr)

"""Port selection tests for the Windows-friendly local server launcher."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from run_server import choose_port  # noqa: E402


class ServerLauncherTests(unittest.TestCase):
    def test_prefers_port_8000_when_available(self) -> None:
        with patch("run_server._can_bind", side_effect=lambda _host, port: port == 8000):
            self.assertEqual(choose_port(), 8000)

    def test_selects_first_available_fallback(self) -> None:
        with patch("run_server._can_bind", side_effect=lambda _host, port: port == 8080):
            self.assertEqual(choose_port(), 8080)

    def test_reports_no_port_when_all_candidates_are_unavailable(self) -> None:
        with patch("run_server._can_bind", return_value=False):
            self.assertIsNone(choose_port())

    def test_ignores_invalid_and_duplicate_candidates(self) -> None:
        with patch("run_server._can_bind", side_effect=lambda _host, port: port == 9000) as bind_check:
            self.assertEqual(choose_port(preferred=9000, fallbacks=(9000, 0, 65536, 9001)), 9000)
            self.assertEqual(bind_check.call_count, 1)


if __name__ == "__main__":
    unittest.main()

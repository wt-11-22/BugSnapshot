import subprocess
import unittest
from datetime import datetime
from unittest.mock import patch, Mock

from collector.event_collector import collect_windows_events


class EventCollectorTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 11, 30, 10, 0, 0)
        self.end = datetime(2026, 11, 30, 10, 15, 0)

    @patch("collector.event_collector.platform.system", return_value="Linux")
    def test_non_windows_returns_empty_list(self, _mock_system):
        self.assertEqual(collect_windows_events(self.start, self.end), [])

    @patch("collector.event_collector.platform.system", return_value="Windows")
    @patch("collector.event_collector.subprocess.run")
    def test_empty_output_means_no_events(self, mock_run, _mock_system):
        mock_run.return_value = Mock(returncode=0, stdout="", stderr="")
        self.assertEqual(collect_windows_events(self.start, self.end), [])

    @patch("collector.event_collector.platform.system", return_value="Windows")
    @patch("collector.event_collector.subprocess.run")
    def test_single_event_json_is_normalized_to_list(self, mock_run, _mock_system):
        mock_run.return_value = Mock(
            returncode=0,
            stdout='{"TimeCreated":"2026-11-30 10:01:00","Id":7000,"LevelDisplayName":"错误","ProviderName":"Service Control Manager","LogName":"System","Message":"service failed"}',
            stderr=""
        )
        result = collect_windows_events(self.start, self.end)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["event_id"], 7000)
        self.assertEqual(result[0]["source"], "Service Control Manager")

    @patch("collector.event_collector.platform.system", return_value="Windows")
    @patch("collector.event_collector.subprocess.run")
    def test_nonzero_powershell_exit_raises_error(self, mock_run, _mock_system):
        mock_run.return_value = Mock(returncode=1, stdout="", stderr="Access denied")
        with self.assertRaisesRegex(RuntimeError, "PowerShell"):
            collect_windows_events(self.start, self.end)

    @patch("collector.event_collector.platform.system", return_value="Windows")
    @patch("collector.event_collector.subprocess.run")
    def test_invalid_json_raises_error(self, mock_run, _mock_system):
        mock_run.return_value = Mock(returncode=0, stdout="not-json", stderr="")
        with self.assertRaisesRegex(RuntimeError, "JSON"):
            collect_windows_events(self.start, self.end)

    @patch("collector.event_collector.platform.system", return_value="Windows")
    @patch("collector.event_collector.subprocess.run", side_effect=subprocess.TimeoutExpired("powershell", 45))
    def test_timeout_raises_clear_error(self, _mock_run, _mock_system):
        with self.assertRaisesRegex(RuntimeError, "45 秒"):
            collect_windows_events(self.start, self.end)


if __name__ == "__main__":
    unittest.main()

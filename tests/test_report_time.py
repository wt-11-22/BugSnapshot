import unittest
from datetime import datetime, timezone

from report.generator import parse_time, parse_log_lines


class ReportTimeTests(unittest.TestCase):
    def test_naive_time_remains_local_time(self):
        value = "2026-11-30 10:18:30"
        self.assertEqual(parse_time(value), datetime(2026, 11, 30, 10, 18, 30))

    def test_utc_time_converts_to_machine_local_time(self):
        source = datetime(2026, 11, 30, 2, 18, 30, tzinfo=timezone.utc)
        expected = source.astimezone().replace(tzinfo=None)
        self.assertEqual(parse_time(source.isoformat()), expected)

    def test_slash_datetime_format_remains_supported(self):
        self.assertEqual(
            parse_time("2026/11/30 10:18:30"),
            datetime(2026, 11, 30, 10, 18, 30)
        )

    def test_log_parser_accepts_iso_timezone_suffix(self):
        logs = [{
            "name": "timezone.log",
            "content": "2026-11-30 02:18:30+00:00 ERROR Database connection failed"
        }]
        records, unparsed = parse_log_lines(logs)
        self.assertEqual(unparsed, 0)
        self.assertEqual(len(records), 1)
        expected = datetime(2026, 11, 30, 2, 18, 30, tzinfo=timezone.utc)
        self.assertEqual(records[0]["datetime"], expected.astimezone().replace(tzinfo=None))
        self.assertEqual(records[0]["level"], "ERROR")


if __name__ == "__main__":
    unittest.main()


class BracketedLogParsingTests(unittest.TestCase):
    def test_parses_bracketed_timestamp_error_line(self):
        from report.generator import parse_log_lines

        records, unparsed = parse_log_lines([{
            "name": "test_application.log",
            "content": "[2026-12-01 08:00:00] ERROR Database connection failed\n"
        }])

        self.assertEqual(unparsed, 0)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["level"], "ERROR")
        self.assertEqual(records[0]["message"], "Database connection failed")

    def test_parses_bracketed_dns_error_for_repair_planner(self):
        from report.generator import parse_log_lines
        from analysis.rule_engine import analyze_faults
        from repair.planner import build_repair_plans

        logs = [{
            "name": "network.log",
            "content": "[2026-12-01 08:00:00] ERROR DNS name resolution failed\n"
        }]
        records, _ = parse_log_lines(logs)
        findings = analyze_faults([], records, "2026-12-01T08:00:00")
        plans = build_repair_plans(findings)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "R004")
        self.assertTrue(plans[0]["executable"])
        self.assertEqual(plans[0]["action"], "flush_dns_cache")

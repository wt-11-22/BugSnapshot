"""修复后自动复核模块测试。"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from repair.verifier import (
    extract_baseline,
    analyze_after,
    compare_verification,
    build_verification,
    SUGGESTED_RESOLVED,
    SUGGESTED_UNRESOLVED,
    SUGGESTED_INCONCLUSIVE,
)


def _finding(rule_id, message="test"):
    return {
        "rule_id": rule_id,
        "rule_name": "test rule",
        "message": message,
        "priority": "中",
        "confidence": "中",
        "nearest_seconds": 10,
        "first_time": "2026-01-01 00:00:00",
        "last_time": "2026-01-01 00:00:05",
        "count": 1,
        "category": "其他异常",
        "source": "test",
        "event_id": "-",
        "log": "-",
        "basis": "",
        "recommendation": "",
        "possible_cause": "",
    }


class ExtractBaselineTests(unittest.TestCase):

    def test_extracts_only_target_rule(self):
        findings = [
            _finding("R004", "dns error"),
            _finding("R002", "crash"),
            _finding("R004", "timeout"),
        ]
        baseline = extract_baseline(findings, "R004")
        self.assertEqual(len(baseline), 2)

    def test_case_insensitive(self):
        findings = [_finding("r004")]
        self.assertEqual(len(extract_baseline(findings, "R004")), 1)

    def test_empty_rule_returns_empty(self):
        self.assertEqual(extract_baseline([_finding("R004")], ""), [])

    def test_ignores_non_dict(self):
        self.assertEqual(extract_baseline(["bad", None], "R004"), [])


class CompareVerificationTests(unittest.TestCase):

    def test_resolved_when_after_clean(self):
        result = compare_verification(
            [_finding("R004")], [], "R004"
        )
        self.assertEqual(result["suggested_status"], SUGGESTED_RESOLVED)
        self.assertEqual(result["baseline_count"], 1)
        self.assertEqual(result["after_count"], 0)

    def test_unresolved_when_after_has_same_rule(self):
        result = compare_verification(
            [_finding("R004")],
            [_finding("R004"), _finding("R002")],
            "R004",
        )
        self.assertEqual(result["suggested_status"], SUGGESTED_UNRESOLVED)
        self.assertEqual(result["after_count"], 1)

    def test_inconclusive_when_no_baseline(self):
        result = compare_verification([], [], "R004")
        self.assertEqual(result["suggested_status"], SUGGESTED_INCONCLUSIVE)

    def test_other_rules_in_after_do_not_count(self):
        result = compare_verification(
            [_finding("R004")], [_finding("R002")], "R004"
        )
        self.assertEqual(result["suggested_status"], SUGGESTED_RESOLVED)

    def test_result_has_notice(self):
        result = compare_verification([_finding("R004")], [], "R004")
        self.assertIn("不能单独证明", result["notice"])


class AnalyzeAfterTests(unittest.TestCase):

    def test_filters_events_before_since(self):
        events = [
            {
                "time": "2026-01-01 00:00:00",
                "event_id": "1",
                "level": "错误",
                "source": "Svc",
                "log": "System",
                "message": "服务启动失败",
            },
            {
                "time": "2026-01-01 00:10:00",
                "event_id": "2",
                "level": "错误",
                "source": "Svc",
                "log": "System",
                "message": "服务启动失败",
            },
        ]
        count, findings = analyze_after(
            events, [], "2026-01-01 00:00:30", "2026-01-01 00:05:00"
        )
        self.assertEqual(count, 1)

    def test_keeps_events_without_time(self):
        events = [
            {
                "event_id": "1",
                "level": "错误",
                "source": "Svc",
                "log": "System",
                "message": "DNS 解析失败",
            }
        ]
        count, _ = analyze_after(events, [], None, "2026-01-01 00:05:00")
        self.assertEqual(count, 1)


class BuildVerificationTests(unittest.TestCase):

    def _session(self):
        return {
            "id": "s1",
            "fault_at": "2026-01-01 00:00:30",
            "events": [
                {
                    "time": "2026-01-01 00:00:25",
                    "event_id": "1",
                    "level": "错误",
                    "source": "Svc",
                    "log": "System",
                    "message": "DNS 域名解析失败 timeout",
                }
            ],
            "logs": [],
        }

    def test_full_flow_with_no_after_data_is_inconclusive(self):
        plan = {"rule_id": "R004", "title": "清理 DNS"}
        result = build_verification(
            self._session(), plan, [], [], "2026-01-01 00:01:00"
        )
        self.assertEqual(result["suggested_status"], SUGGESTED_INCONCLUSIVE)
        self.assertEqual(result["after_data_count"], 0)
        self.assertGreater(result["baseline_count"], 0)

    def test_full_flow_with_clean_after_data_is_resolved(self):
        plan = {"rule_id": "R004", "title": "清理 DNS"}
        # 修复后的数据有内容，但不含 R004 线索。
        after_events = [
            {
                "time": "2026-01-01 00:05:00",
                "event_id": "2",
                "level": "错误",
                "source": "Svc",
                "log": "System",
                "message": "服务 jwNetfilter 启动失败",
            }
        ]
        result = build_verification(
            self._session(), plan, after_events, [], "2026-01-01 00:01:00"
        )
        self.assertEqual(result["suggested_status"], SUGGESTED_RESOLVED)
        self.assertGreater(result["after_data_count"], 0)


class VerificationDatabaseTests(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "data" / "t.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_and_list_verification_checks(self):
        from storage import database

        with mock.patch.object(database, "DB_PATH", self.db):
            database.save_verification_check(
                "s1",
                {"rule_id": "R004", "action": "flush_dns_cache", "title": "DNS"},
                {
                    "suggested_status": SUGGESTED_RESOLVED,
                    "rule_id": "R004",
                    "reason": "测试",
                    "baseline_count": 2,
                    "after_count": 0,
                    "after_data_count": 3,
                    "confirmed_by_user": True,
                    "user_status": "resolved",
                },
            )
            records = database.list_verification_checks("s1")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["suggested_status"], SUGGESTED_RESOLVED)
        self.assertTrue(records[0]["payload"]["confirmed_by_user"])


if __name__ == "__main__":
    unittest.main()

import unittest
from datetime import datetime, timedelta

from analysis.rule_engine import RULES, match_rule, analyze_correlations


class RuleMatchingTests(unittest.TestCase):
    def test_all_known_rules_and_fallback(self):
        cases = [
            ("服务启动失败，找不到指定的路径", "R001"),
            ("Application Error: unhandled exception", "R002"),
            ("Database connection failed", "R003"),
            ("Network request timeout", "R004"),
            ("Out of memory", "R005"),
            ("Disk full", "R006"),
            ("Access denied", "R007"),
            # v0.3.2 新增规则
            ("蓝屏 IRQL_NOT_LESS_OR_EQUAL", "R009"),
            ("Failed to load device driver", "R010"),
            ("Windows Update 0x80070005 更新失败", "R011"),
            ("系统文件损坏 system file corrupt", "R012"),
            ("登录失败 login failed", "R013"),
            ("应用程序 not responding", "R014"),
            ("unclassified event text", "R008")
        ]
        for message, expected_id in cases:
            with self.subTest(message=message):
                self.assertEqual(match_rule(message)["id"], expected_id)

    def test_all_rules_have_required_fields_and_unique_ids(self):
        required = {
            "id", "name", "category", "patterns",
            "cause", "recommendation"
        }
        ids = [rule["id"] for rule in RULES]
        self.assertEqual(len(ids), len(set(ids)), "规则 ID 必须唯一")
        for rule in RULES:
            with self.subTest(rule=rule.get("id")):
                self.assertTrue(required.issubset(rule.keys()))
                self.assertTrue(rule["patterns"], "规则必须有匹配模式")
                self.assertTrue(rule["name"], "规则必须有名称")

    def test_new_rules_do_not_shadow_legacy_rules(self):
        # 新增规则不得抢占已有规则的匹配（旧规则按序在前）。
        legacy_cases = [
            ("服务启动失败，找不到指定的路径", "R001"),
            ("Application Error: unhandled exception", "R002"),
            ("Database connection failed", "R003"),
            ("Network request timeout", "R004"),
            ("Out of memory", "R005"),
            ("Disk full", "R006"),
            ("Access denied", "R007"),
        ]
        for message, expected_id in legacy_cases:
            with self.subTest(message=message):
                self.assertEqual(match_rule(message)["id"], expected_id)


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.base = datetime(2026, 11, 30, 10, 18, 30)

    def test_correlates_different_sources_inside_window(self):
        findings = [
            {
                "event_id": "7000", "source": "Service Control Manager",
                "first_time": self.base, "last_time": self.base,
                "priority": "高", "rule_id": "R001",
                "rule_name": "Windows 服务启动失败",
                "message": "服务启动失败", "recommendation": "检查服务路径"
            },
            {
                "event_id": "-", "source": "程序日志",
                "first_time": self.base + timedelta(minutes=2),
                "last_time": self.base + timedelta(minutes=2),
                "priority": "中", "rule_id": "R004",
                "rule_name": "网络超时", "message": "Network timeout",
                "recommendation": "检查网络"
            }
        ]
        groups = analyze_correlations(findings, window_seconds=600)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["finding_count"], 2)
        self.assertEqual(groups[0]["nearest_gap_seconds"], 120)
        self.assertIn("不能单独证明", groups[0]["notice"])

    def test_does_not_correlate_findings_outside_window(self):
        findings = [
            {
                "event_id": "7000", "source": "Service Control Manager",
                "first_time": self.base, "last_time": self.base,
                "priority": "高", "rule_id": "R001", "rule_name": "服务启动失败",
                "message": "服务启动失败", "recommendation": "检查路径"
            },
            {
                "event_id": "-", "source": "程序日志",
                "first_time": self.base + timedelta(minutes=20),
                "last_time": self.base + timedelta(minutes=20),
                "priority": "低", "rule_id": "R008", "rule_name": "通用错误",
                "message": "other", "recommendation": "检查日志"
            }
        ]
        self.assertEqual(analyze_correlations(findings, window_seconds=600), [])

    def test_same_source_findings_are_not_linked(self):
        findings = [
            {
                "event_id": "7000", "source": "Service Control Manager",
                "first_time": self.base, "last_time": self.base,
                "priority": "高", "rule_id": "R001", "rule_name": "服务启动失败",
                "message": "服务启动失败", "recommendation": "检查路径"
            },
            {
                "event_id": "7001", "source": "Service Control Manager",
                "first_time": self.base + timedelta(seconds=30),
                "last_time": self.base + timedelta(seconds=30),
                "priority": "中", "rule_id": "R001", "rule_name": "服务启动失败",
                "message": "另一个服务失败", "recommendation": "检查服务"
            }
        ]
        self.assertEqual(analyze_correlations(findings, window_seconds=600), [])


if __name__ == "__main__":
    unittest.main()

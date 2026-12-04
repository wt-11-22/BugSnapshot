import unittest
from unittest.mock import Mock

from repair.planner import build_repair_plans
from repair.executor import execute_repair_plan, RepairError, RepairCancelled
from analysis.rule_engine import match_rule


class RepairPlannerTests(unittest.TestCase):
    def finding(self, rule_id, message, source="程序日志"):
        return {
            "rule_id": rule_id,
            "rule_name": "测试规则",
            "source": source,
            "message": message,
            "possible_cause": "测试原因",
        }

    def test_dns_specific_network_error_is_classified_as_r004(self):
        self.assertEqual(match_rule("DNS name resolution failed")["id"], "R004")
        self.assertEqual(match_rule("域名解析失败")["id"], "R004")

    def test_dns_specific_network_error_is_executable(self):
        plans = build_repair_plans([
            self.finding("R004", "DNS name resolution failed")
        ])
        self.assertEqual(len(plans), 1)
        self.assertTrue(plans[0]["executable"])
        self.assertEqual(plans[0]["action"], "flush_dns_cache")

    def test_generic_timeout_is_not_automatically_repaired(self):
        plans = build_repair_plans([
            self.finding("R004", "Connection timed out")
        ])
        self.assertFalse(plans[0]["executable"])
        self.assertIsNone(plans[0]["action"])

    def test_service_failure_is_manual_only(self):
        plans = build_repair_plans([
            self.finding("R001", "jwNetfilter service failed to start")
        ])
        self.assertFalse(plans[0]["executable"])

    def test_software_database_failure_is_manual_only(self):
        plans = build_repair_plans([
            self.finding("R003", "Database connection failed")
        ])
        self.assertFalse(plans[0]["executable"])


class RepairExecutorTests(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "executable": True,
            "action": "flush_dns_cache",
            "rule_id": "R004",
        }

    def test_requires_explicit_approval(self):
        with self.assertRaises(RepairError):
            execute_repair_plan(self.plan, approved=False, is_windows=True)

    def test_rejects_unknown_action(self):
        plan = dict(self.plan, action="run_arbitrary_command")
        with self.assertRaises(RepairError):
            execute_repair_plan(plan, approved=True, is_windows=True)

    def test_rejects_non_windows(self):
        with self.assertRaises(RepairError):
            execute_repair_plan(self.plan, approved=True, is_windows=False)

    def test_runs_only_ipconfig_flushdns(self):
        runner = Mock(return_value=Mock(returncode=0, stdout="Successfully flushed the DNS Resolver Cache.", stderr=""))
        result = execute_repair_plan(
            self.plan, approved=True, runner=runner, is_windows=True
        )
        args, kwargs = runner.call_args
        self.assertEqual(args[0], ["ipconfig", "/flushdns"])
        self.assertFalse(kwargs["shell"])
        self.assertTrue(result["success"])
        self.assertIn("重新运行原来失败的程序", result["verification"])

    def test_reports_command_failure(self):
        runner = Mock(return_value=Mock(returncode=1, stdout="", stderr="Access denied"))
        result = execute_repair_plan(
            self.plan, approved=True, runner=runner, is_windows=True
        )
        self.assertFalse(result["success"])
        self.assertIn("Access denied", result["output"])

    def test_success_is_not_claimed_as_fault_resolved(self):
        runner = Mock(return_value=Mock(returncode=0, stdout="done", stderr=""))
        result = execute_repair_plan(self.plan, approved=True, runner=runner, is_windows=True)
        self.assertEqual(result["execution_status"], "success")
        self.assertEqual(result["verification_status"], "pending_manual")

    def test_uac_cancel_is_a_distinct_status(self):
        def cancel(_action):
            raise RepairCancelled("用户取消授权")
        with self.assertRaises(RepairCancelled):
            execute_repair_plan(self.plan, approved=True, is_windows=True, elevated_runner=cancel)


if __name__ == "__main__":
    unittest.main()
